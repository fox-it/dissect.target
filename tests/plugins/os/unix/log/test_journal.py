from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING

import pytest
from flow.record.fieldtypes import datetime as dt

from dissect.target.plugins.os.unix.log import journal
from dissect.target.plugins.os.unix.log.journal import JournalMessagePriority, JournalPlugin
from tests._utils import absolute_path

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


def test_journal_plugin(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test linux systemd journal file parsing."""
    data_file = absolute_path("_data/plugins/os/unix/log/journal/journal")
    fs_unix.map_file("var/log/journal/1337/user-1000.journal", data_file)
    target_unix.add_plugin(JournalPlugin)

    results = list(target_unix.journal())
    assert len(results) == 2

    record = results[0]
    assert record.ts == dt("2023-05-19T16:22:38.841870+00:00")
    assert record.message == (
        "Window manager warning: last_user_time (928062) is greater than comparison timestamp (928031).  "
        "This most likely represents a buggy client sending inaccurate timestamps in messages such as "
        "_NET_ACTIVE_WINDOW.  Trying to work around..."
    )
    assert record.syslog_facility == "3"
    assert record.syslog_identifier == "gnome-shell"
    assert record.pid == 2096
    assert record.transport == "stdout"
    assert record.kernel_boot_id == "5ffb8dae595f4679988508fd45d9c8c4"
    assert record.priority == "info"
    assert record.source == "/var/log/journal/1337/user-1000.journal"


@pytest.mark.benchmark
def test_benchmark_journal(target_unix: Target, fs_unix: VirtualFilesystem, benchmark: BenchmarkFixture) -> None:
    """Test if we can parse some large journal files. this demonstrates how slow the journal plugin is."""
    system_journal = absolute_path("_data/plugins/os/unix/log/journal/system.journal")
    user_journal = absolute_path("_data/plugins/os/unix/log/journal/user-1000.journal")

    fs_unix.map_file("/var/log/journal/deadbeef/system.journal", system_journal)  # contains 252 entries
    fs_unix.map_file("/var/log/journal/deadbeef/user-1000.journal", user_journal)  # contains 17986 entries

    result = benchmark(lambda: next(JournalPlugin(target_unix).journal()))

    assert result.ts == datetime(2025, 1, 15, 14, 25, 1, 607354, tzinfo=timezone.utc)
    assert result.message == "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"


def test_journal_plugin_unused_object(
    caplog: pytest.LogCaptureFixture, target_unix: Target, fs_unix: VirtualFilesystem
) -> None:
    """Test if we can handle OBJECT_UNUSED in journal files correctly."""
    # unused.journal is a modified copy of system.journal at offset 0x393260.
    # the next_entry_array_offset was set from 0x00 to 0x3C1337.
    data_file = absolute_path("_data/plugins/os/unix/log/journal/unused.journal")
    fs_unix.map_file("/var/log/journal/deadbeef/system.journal", data_file)
    target_unix.add_plugin(JournalPlugin)

    with caplog.at_level(logging.WARNING, target_unix.log.name):
        results = list(target_unix.journal())

    assert "ObjectType OBJECT_UNUSED encountered for next OBJECT_ENTRY_ARRAY offset at 0x3C1337" in caplog.text
    assert len(results) == 252


@pytest.mark.parametrize(
    ("input", "expected_name", "expected_value"),
    [
        (0, "EMERG", 0),
        (1, "ALERT", 1),
        (2, "CRIT", 2),
        (3, "ERR", 3),
        (4, "WARNING", 4),
        (5, "NOTICE", 5),
        (6, "INFO", 6),
        (7, "DEBUG", 7),
        (1337, "1337", 1337),
    ],
)
def test_journal_plugin_priority_enum(input: int, expected_name: str, expected_value: int) -> None:
    """Test if we can handle different priority values."""
    priority = JournalMessagePriority(input)
    assert priority.name == expected_name
    assert priority.value == expected_value


class CountingFile(io.BytesIO):
    """A file that counts the bytes read from it."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, n: int | None = -1) -> bytes:
        data = super().read(n)
        self.bytes_read += len(data)
        return data

    def readinto(self, b: bytearray) -> int:
        n = super().readinto(b)
        self.bytes_read += n
        return n


def test_journal_reads_file_once(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Parsing reads each journal file about once, not a block per object it seeks to."""
    with absolute_path("_data/plugins/os/unix/log/journal/user-1000.journal").open("rb") as fh:
        data = fh.read()
    counting = CountingFile(data)
    fs_unix.map_file_fh("var/log/journal/deadbeef/user-1000.journal", counting)
    target_unix.add_plugin(JournalPlugin)

    assert len(list(target_unix.journal())) == 17986
    assert counting.bytes_read <= len(data) * 1.1


@pytest.mark.parametrize("name", ["journal", "system.journal", "unused.journal", "user-1000.journal"])
def test_journal_in_memory_matches_streamed(name: str, target_unix: Target) -> None:
    """Files over the in-memory limit are streamed; both paths yield the same entries."""
    with absolute_path(f"_data/plugins/os/unix/log/journal/{name}").open("rb") as fh:
        data = fh.read()

    in_memory = list(journal.JournalFile(io.BytesIO(data), target_unix))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(journal, "JOURNAL_MAX_IN_MEMORY", 0)
        streamed_file = journal.JournalFile(io.BytesIO(data), target_unix)
        assert streamed_file._buf is None
        streamed = list(streamed_file)

    assert in_memory
    assert in_memory == streamed


def test_journal_truncated(caplog: pytest.LogCaptureFixture, target_unix: Target) -> None:
    """A truncated file yields the entries before the truncation and a warning."""
    with absolute_path("_data/plugins/os/unix/log/journal/user-1000.journal").open("rb") as fh:
        data = fh.read()
    entries = list(journal.JournalFile(io.BytesIO(data), target_unix))

    array_offset = journal.JournalFile(io.BytesIO(data), target_unix).header.entry_array_offset
    while next_offset := int.from_bytes(data[array_offset + 16 : array_offset + 24], "little"):
        array_offset = next_offset

    # Cut the file right before its last entry array, and after the first item of that array. The first entry of an
    # array is stored before the array, so the second file has one more entry.
    counts = []
    for size in (array_offset, array_offset + 32):
        caplog.clear()
        with caplog.at_level(logging.WARNING, target_unix.log.name):
            truncated = list(journal.JournalFile(io.BytesIO(data[:size]), target_unix))

        assert truncated == entries[: len(truncated)]
        assert f"Truncated journal file at offset 0x{array_offset:X}" in caplog.text
        counts.append(len(truncated))

    assert 0 < counts[0] < len(entries)
    assert counts[1] == counts[0] + 1
