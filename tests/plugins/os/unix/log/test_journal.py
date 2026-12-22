from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from flow.record.fieldtypes import datetime as dt

from dissect.target.plugins.os.unix.log import journal
from dissect.target.plugins.os.unix.log.journal import JournalFile, JournalMessagePriority, JournalPlugin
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
    ("name", "num_records", "index", "ts", "hostname", "identifier", "pid", "message"),
    [
        pytest.param(
            "xz.journal",
            2101,
            1934,
            "2017-02-06T16:22:51.359809+00:00",
            "test-VirtualBox",
            "root",
            22881,
            "a" * 998,
            id="xz",
        ),
        pytest.param(
            "lz4.journal",
            85,
            84,
            "2018-07-03T15:19:04.667807+00:00",
            "testlol",
            "test",
            34757,
            " textual user names.  " + "Yes, as you found out 0day is not a valid username. I wonder which tool per",
            id="lz4",
        ),
        pytest.param(
            "zstd.journal",
            1,
            0,
            "2023-09-26T07:42:46.445209+00:00",
            "DESKTOP-QCDE2BT",
            "testapp",
            197,
            "Some large string: " + "A" * 512,
            id="zstd",
        ),
    ],
)
def test_journal_plugin_compression(
    name: str,
    num_records: int,
    index: int,
    ts: str,
    hostname: str,
    identifier: str,
    pid: int,
    message: str,
    target_unix: Target,
    fs_unix: VirtualFilesystem,
) -> None:
    """Test if we can parse journal files with compressed messages.

    The XZ and LZ4 files use the regular format, the ZSTD file uses the compact format.

    References:
        - https://github.com/log2timeline/plaso/tree/main/test_data/systemd/journal
    """
    fs_unix.map_file(f"/var/log/journal/deadbeef/{name}", absolute_path(f"_data/plugins/os/unix/log/journal/{name}"))
    target_unix.add_plugin(JournalPlugin)

    results = list(target_unix.journal())
    assert len(results) == num_records

    record = results[index]
    assert record.ts == dt(ts)
    assert record.journal_hostname == hostname
    assert record.syslog_identifier == identifier
    assert record.pid == pid
    assert record.message.startswith(message)


@pytest.mark.parametrize("max_cached", [journal.MAX_CACHED_DATA_OBJECTS, 1])
def test_journal_plugin_shared_data_objects(max_cached: int, target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test if data objects that are shared by entries are parsed once, unless there are too many to remember."""
    data_file = absolute_path("_data/plugins/os/unix/log/journal/system.journal")
    fs_unix.map_file("/var/log/journal/deadbeef/system.journal", data_file)
    target_unix.add_plugin(JournalPlugin)

    with (
        patch.object(journal, "MAX_CACHED_DATA_OBJECTS", max_cached),
        patch.object(
            JournalFile, "_parse_data_object", autospec=True, side_effect=JournalFile._parse_data_object
        ) as mock_parse,
    ):
        results = list(target_unix.journal())

    # The results should be the same, regardless of how many data objects we remember
    assert len(results) == 252
    assert {r.journal_hostname for r in results} == {"ubuntu"}
    assert len({r.message for r in results}) == 252

    # The 252 entries refer to 1056 unique data objects, 7331 times in total
    if max_cached == 1:
        assert 1056 < mock_parse.call_count <= 7331
    else:
        assert mock_parse.call_count == 1056


def test_journal_plugin_priority_emerg(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test if we don't lose the priority of messages with the highest priority, which has the value 0.

    References:
        - https://github.com/systemd/systemd/tree/main/test/test-journals/no-rtc
    """
    data_file = absolute_path("_data/plugins/os/unix/log/journal/emerg.journal")
    fs_unix.map_file("/var/log/journal/deadbeef/system.journal~", data_file)
    target_unix.add_plugin(JournalPlugin)

    results = list(target_unix.journal())
    assert len(results) == 2736
    assert len([r for r in results if r.priority == "emerg"]) == 2
    # Not every message has a priority
    assert len([r for r in results if r.priority is None]) == 446


@pytest.mark.parametrize(
    ("name", "warning"),
    [
        # An entry array refers to an object that is not an entry array
        pytest.param("corrupt.journal", "Unable to read remaining entries of journal file", id="corrupt"),
        # An entry array refers to itself as the next entry array
        pytest.param("loop.journal", "Entry array at offset 0x3030 was already read", id="loop"),
    ],
)
def test_journal_plugin_corrupt_entry_array(
    name: str, warning: str, caplog: pytest.LogCaptureFixture, target_unix: Target, fs_unix: VirtualFilesystem
) -> None:
    """Test if we stop reading a journal file with a corrupt entry array, and still read the journal files after it.

    References:
        - https://github.com/systemd/systemd/tree/main/test/test-journals
    """
    data_dir = absolute_path("_data/plugins/os/unix/log/journal")
    fs_unix.map_file("/var/log/journal/deadbeef/a.journal", data_dir.joinpath(name))
    fs_unix.map_file("/var/log/journal/deadbeef/b.journal", data_dir.joinpath("system.journal"))
    target_unix.add_plugin(JournalPlugin)

    with caplog.at_level(logging.WARNING, target_unix.log.name):
        results = list(target_unix.journal())

    assert warning in caplog.text
    assert len([r for r in results if r.source == "/var/log/journal/deadbeef/b.journal"]) == 252


def test_journal_plugin_corrupt_entries(
    caplog: pytest.LogCaptureFixture, target_unix: Target, fs_unix: VirtualFilesystem
) -> None:
    """Test if corrupt values don't prevent us from reading the entries after it.

    The first three entries have a PID that is not a number. These are followed by entries with a timestamp that is out
    of range, with three more entries in between that do have a valid timestamp.

    References:
        - https://github.com/systemd/systemd/tree/main/test/test-journals
    """
    data_file = absolute_path("_data/plugins/os/unix/log/journal/timestamp.journal")
    fs_unix.map_file("/var/log/journal/deadbeef/system.journal", data_file)
    target_unix.add_plugin(JournalPlugin)

    with caplog.at_level(logging.WARNING):
        results = list(target_unix.journal())

    assert "Unable to cast" in caplog.text
    assert "Unable to read Journal EntryObject at offset" in caplog.text

    assert [r.ts for r in results] == [
        dt("2016-04-11T07:06:48.581168+00:00"),
        dt("2016-04-11T07:06:48.581168+00:00"),
        dt("2016-04-11T07:06:48.581168+00:00"),
        dt("1970-01-01T00:00:00+00:00"),
        dt("1970-01-03T09:15:58.430256+00:00"),
        dt("1970-01-03T09:15:58.430256+00:00"),
    ]
    assert results[0].message.startswith("000000000000000")
    assert results[0].pid is None


@pytest.mark.parametrize(
    ("size", "expected_records", "warnings"),
    [
        pytest.param(100, 0, ["Unable to parse journal file structure"], id="header"),
        pytest.param(272, 0, ["Journal file is truncated at 0x3795E0"], id="after-header"),
        pytest.param(3642858, 0, ["Unable to read remaining entries of journal file"], id="entry-array"),
        pytest.param(
            8 * 1024 * 1024,
            7085,
            ["Unable to read Journal EntryObject at offset", "Journal file is truncated at 0x942D00"],
            id="entries",
        ),
    ],
)
def test_journal_plugin_truncated(
    size: int,
    expected_records: int,
    warnings: list[str],
    caplog: pytest.LogCaptureFixture,
    target_unix: Target,
    fs_unix: VirtualFilesystem,
) -> None:
    """Test if we read the entries that are left in a truncated journal file, and still read the journal files after it.

    A journal file can be truncated if it was copied while it was being written, or if the copy was interrupted. The
    file is cut in the header, after the header, in the first entry array and halfway through the entries.
    """
    data_dir = absolute_path("_data/plugins/os/unix/log/journal")
    with data_dir.joinpath("user-1000.journal").open("rb") as fh:
        fs_unix.map_file_fh("/var/log/journal/deadbeef/a.journal", io.BytesIO(fh.read(size)))
    fs_unix.map_file("/var/log/journal/deadbeef/b.journal", data_dir.joinpath("system.journal"))
    target_unix.add_plugin(JournalPlugin)

    with caplog.at_level(logging.WARNING, target_unix.log.name):
        results = list(target_unix.journal())

    for warning in warnings:
        assert warning in caplog.text

    # The entries that are left are read completely, up to the point where the file is truncated
    truncated = [r for r in results if r.source == "/var/log/journal/deadbeef/a.journal"]
    assert len(truncated) == expected_records
    if expected_records:
        assert truncated[-1].ts == dt("2025-01-15T14:25:22.884973+00:00")
        assert truncated[-1].message == (
            "this is a random message for the journal! "
            "772b97a36daeefc09686d4d965ebce825dc59165b9775ddb9b3d3f2d150c 178d"
        )

    assert len([r for r in results if r.source == "/var/log/journal/deadbeef/b.journal"]) == 252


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
