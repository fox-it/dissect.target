from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    import pytest
    from flow.record import Record

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native transfer from Linux AnyDesk 8.1.1 to Windows Sandbox AnyDesk 9.8.5 on 2026-12-08.
# The Linux Upload button was clicked at 18:48:22.583 UTC. The UI showed 98.90/256 MiB at 18:49:18.993;
# Cancel was clicked at 18:49:27.123, leaving a 120789074-byte partial file from a 268435456-byte source.
# The parser must preserve the native cancel label and approximate sizes, without inferring completion or exact bytes.
# Windows source: lab/interrupted/windows-snapshots/after-cancel/user/file_transfer_trace.txt (UTF-16LE, no BOM, LF).
# Linux source: lab/interrupted/linux-snapshots/after-cancel/etc/anydesk/file_transfer_trace.txt (UTF-8, no BOM, LF).
NATIVE_WINDOWS_BYTES = (
    "File Manager\t2026-12-08, 18:48\tstart \tdownload\t"
    "'lab-random-256MiB-interrupt.bin' (~0 B out of 256.00 MiB)\n"
    "File Manager\t2026-12-08, 18:49\tcancel\tdownload\t"
    "'lab-random-256MiB-interrupt.bin' (~115.19 MiB out of 256.00 MiB)\n"
).encode("utf-16-le")
NATIVE_LINUX_BYTES = (
    b"File Manager\t2026-12-08, 18:48\tstart \tupload  \t"
    b"'lab-random-256MiB-interrupt.bin' (~0 B out of 256.00 MiB)\n"
    b"File Manager\t2026-12-08, 18:49\tcancel\tupload  \t"
    b"'lab-random-256MiB-interrupt.bin' (~115.19 MiB out of 256.00 MiB)\n"
)


def _assert_interrupted_transfer(records: list[Record], source: str, direction: str) -> None:
    assert len(records) == 2
    assert [record.ts for record in records] == [
        datetime(2026, 12, 8, 18, 48, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 18, 49, tzinfo=timezone.utc),
    ]
    assert [record.status for record in records] == ["start", "cancel"]
    assert all(record.method == "File Manager" and record.direction == direction for record in records)
    assert all(record.filename == "lab-random-256MiB-interrupt.bin" for record in records)
    assert [record.transferred_size for record in records] == ["~0 B", "~115.19 MiB"]
    assert all(record.total_size == "256.00 MiB" for record in records)
    assert all(record.source == source for record in records)


def test_anydesk_native_interrupted_windows_download(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    assert hashlib.sha256(NATIVE_WINDOWS_BYTES).hexdigest() == (
        "0df6f9d14c513e6320cc02bcb107463cfaf3625f33ea5298b599efd7aa28f7e8"
    )
    path = "Users/John/AppData/Roaming/AnyDesk/file_transfer_trace.txt"
    fs_win.map_file_fh(path, BytesIO(NATIVE_WINDOWS_BYTES))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.filetransfer())

    _assert_interrupted_transfer(records, f"C:/{path}", "download")
    assert [record.message for record in records] == [
        line.replace("\t", " ") for line in NATIVE_WINDOWS_BYTES.decode("utf-16-le").splitlines()
    ]
    user = target_win_users.user_details.find(username="John").user
    assert all(record.username == user.name and record.user_id == user.sid for record in records)
    assert all(record.user_home == user.home for record in records)
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]


def test_anydesk_native_interrupted_linux_upload(
    target_unix_users: Target, fs_unix: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    assert hashlib.sha256(NATIVE_LINUX_BYTES).hexdigest() == (
        "618959c49a694411b9c34e3ccec68d401028da9b351acc6f54ed25a8d9fe28b7"
    )
    path = "/etc/anydesk/file_transfer_trace.txt"
    fs_unix.map_file_fh(path, BytesIO(NATIVE_LINUX_BYTES))
    target_unix_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_unix_users.anydesk.filetransfer())

    _assert_interrupted_transfer(records, path, "upload")
    assert [record.message for record in records] == [
        line.replace("\t", " ") for line in NATIVE_LINUX_BYTES.decode("utf-8").splitlines()
    ]
    assert all(record.username is None and record.user_id is None and record.user_home is None for record in records)
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]
