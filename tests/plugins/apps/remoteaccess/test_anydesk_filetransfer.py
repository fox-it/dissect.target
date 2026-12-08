from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from flow.record import Record

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native file-manager transfers between Windows AnyDesk 9.8.5 and Linux AnyDesk 8.1.1 on 2026-12-08.
# Windows writes UTF-16LE without BOM; Linux writes UTF-8 without BOM. Both captures use LF endings.
# The two capture texts differ only in the local upload/download perspective; hashes verify exact reconstruction.
NATIVE_WINDOWS_TEXT = (
    "File Manager\t2026-12-08, 17:27\tstart \tupload  \t'win spaces.txt' (~0 B out of 27 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tupload  \t'win_O'Brien.txt' (~0 B out of 30 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tupload  \t'win_ascii.txt' (~0 B out of 31 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tupload  \t'win_café.txt' (~0 B out of 27 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tupload  \t'win spaces.txt' (~27 B out of 27 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tupload  \t'win_O'Brien.txt' (~30 B out of 30 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tupload  \t'win_ascii.txt' (~31 B out of 31 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tupload  \t'win_café.txt' (~27 B out of 27 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'O'Brien.txt' (~0 B out of 44 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'ascii.txt' (~0 B out of 39 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'bytes.bin' (~0 B out of 4.00 KiB)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'café_日本語.txt' (~0 B out of 40 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'one mebibyte.bin' (~0 B out of 1024.00 KiB)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'two words.txt' (~0 B out of 38 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'O'Brien.txt' (~44 B out of 44 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'ascii.txt' (~39 B out of 39 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'bytes.bin' (~4.00 KiB out of 4.00 KiB)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'café_日本語.txt' (~40 B out of 40 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'two words.txt' (~38 B out of 38 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'one mebibyte.bin' (~1024.00 KiB out of 1024.00 KiB)\n"
)
NATIVE_WINDOWS_BYTES = NATIVE_WINDOWS_TEXT.encode("utf-16-le")
NATIVE_LINUX_TEXT = (
    NATIVE_WINDOWS_TEXT.replace("\tupload  \t", "\tUPLOAD\t")
    .replace("\tdownload\t", "\tupload  \t")
    .replace("\tUPLOAD\t", "\tdownload\t")
)
NATIVE_LINUX_BYTES = NATIVE_LINUX_TEXT.encode("utf-8")


def _assert_native_transfers(records: list[Record], source: str, upload_count: int) -> None:
    assert len(records) == 20
    assert Counter(record.status for record in records) == {"start": 10, "finish": 10}
    assert Counter(record.direction for record in records) == {"upload": upload_count, "download": 20 - upload_count}
    assert all(record.method == "File Manager" for record in records)
    assert all(record.ts == datetime(2026, 12, 8, 17, 27, tzinfo=timezone.utc) for record in records)
    assert all(record.source == source for record in records)
    assert Counter(str(record.filename) for record in records) == {
        "win spaces.txt": 2,
        "win_O'Brien.txt": 2,
        "win_ascii.txt": 2,
        "win_café.txt": 2,
        "O'Brien.txt": 2,
        "ascii.txt": 2,
        "bytes.bin": 2,
        "café_日本語.txt": 2,
        "one mebibyte.bin": 2,
        "two words.txt": 2,
    }
    assert all(record.transferred_size == "~0 B" for record in records if record.status == "start")
    finished = {str(record.filename): record for record in records if record.status == "finish"}
    assert finished["bytes.bin"].transferred_size == "~4.00 KiB"
    assert finished["bytes.bin"].total_size == "4.00 KiB"
    assert finished["one mebibyte.bin"].transferred_size == "~1024.00 KiB"
    assert finished["one mebibyte.bin"].total_size == "1024.00 KiB"


def test_anydesk_filetransfer_native_windows(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    assert hashlib.sha256(NATIVE_WINDOWS_BYTES).hexdigest() == (
        "2918fe6dcefda9661fc33da373451db3ba47b7494a8b9a78b87a64d3b093d5d0"
    )
    path = "Users/John/AppData/Roaming/AnyDesk/file_transfer_trace.txt"
    fs_win.map_file_fh(path, BytesIO(NATIVE_WINDOWS_BYTES))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.filetransfer())

    _assert_native_transfers(records, f"C:/{path}", upload_count=8)
    assert [record.message for record in records] == [
        line.replace("\t", " ") for line in NATIVE_WINDOWS_TEXT.splitlines()
    ]
    user = target_win_users.user_details.find(username="John").user
    assert all(record.username == user.name and record.user_id == user.sid for record in records)


def test_anydesk_filetransfer_native_linux(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    assert hashlib.sha256(NATIVE_LINUX_BYTES).hexdigest() == (
        "01ab5bdedc5362d1d795162b37844486b959f31623be2e08e2bc3a2658db63c2"
    )
    path = "/etc/anydesk/file_transfer_trace.txt"
    fs_unix.map_file_fh(path, BytesIO(NATIVE_LINUX_BYTES))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.filetransfer())

    _assert_native_transfers(records, path, upload_count=12)
    assert [record.message for record in records] == [
        line.replace("\t", " ") for line in NATIVE_LINUX_TEXT.splitlines()
    ]
    assert all(record.username is None and record.user_id is None for record in records)


@pytest.mark.parametrize(("method", "padding"), [("Clipboard", "\t\t"), ("File Manager", "\t"), ("Clipboard", "\t \t")])
def test_anydesk_filetransfer_column_padding(
    target_win_users: Target, fs_win: VirtualFilesystem, method: str, padding: str
) -> None:
    # Synthetic padding variants retain the established clipboard format and file-manager layout.
    line = f"{method}{padding}2026-12-08, 17:27\tstart \tdownload\t'O'Brien.txt' (~0 B out of 44 B)"
    fs_win.map_file_fh("ProgramData/AnyDesk/file_transfer_trace.txt", BytesIO(line.encode("utf-16-le")))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.filetransfer())

    assert len(records) == 1
    assert records[0].method == method
    assert records[0].filename == "O'Brien.txt"
    assert records[0].status == "start"
    assert records[0].direction == "download"
    assert records[0].transferred_size == "~0 B"
    assert records[0].total_size == "44 B"
    assert records[0].message == line.replace("\t", " ")


@pytest.mark.parametrize(
    ("directory", "username"),
    [
        ("ProgramData/AnyDesk/ad_custom", None),
        ("Users/John/AppData/Roaming/AnyDesk/ad_custom", "John"),
    ],
)
def test_anydesk_filetransfer_custom_windows_paths(
    target_win_users: Target, fs_win: VirtualFilesystem, directory: str, username: str | None
) -> None:
    # Native bytes mapped into synthetic custom-client locations.
    fs_win.map_file_fh(f"{directory}/file_transfer_trace.txt", BytesIO(NATIVE_WINDOWS_BYTES))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.filetransfer())

    assert len(records) == 20
    assert all(record.username == username for record in records)


@pytest.mark.parametrize("directory", ["/root/.anydesk", "/root/.anydesk_ad_custom"])
def test_anydesk_filetransfer_unix_user_paths(
    target_unix_users: Target, fs_unix: VirtualFilesystem, directory: str
) -> None:
    # Native bytes mapped into additional supported user/config directories.
    path = f"{directory}/file_transfer_trace.txt"
    fs_unix.map_file_fh(path, BytesIO(NATIVE_LINUX_BYTES))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.filetransfer())

    _assert_native_transfers(records, path, upload_count=12)
    assert all(record.username == "root" and record.user_id == "0" for record in records)


def test_anydesk_filetransfer_skips_malformed_lines(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    malformed = [
        "not a file transfer record",
        "Clipboard\t\t2026-12-08, 17:27",
        "File Manager\t2026-02-30, 17:27\tstart\tupload\t'bad-date.txt' (~0 B out of 44 B)",
        "File Manager\t2026-12-08, 17:27\tstart\tupload\tmissing filename and sizes",
        "File Manager\t2026-12-08, 17:27\tstart\tupload\t'broken.txt (~0 B out of 44 B)",
        "File Manager\t2026-12-08, 17:27\t\tupload\t'no-status.txt' (~0 B out of 44 B)",
        "File Manager\t2026-12-08, 17:27\tstart\tupload\t'extra.txt' (~0 B out of 44 B)\textra",
    ]
    valid = NATIVE_WINDOWS_TEXT.splitlines()[1]
    data = "\n".join([valid, *malformed, valid]).encode("utf-16-le")
    fs_win.map_file_fh("ProgramData/AnyDesk/file_transfer_trace.txt", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.filetransfer())

    assert len(records) == 2
    assert all(record.filename == "win_O'Brien.txt" for record in records)
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert len(warnings) == len(malformed)
    assert all("file_transfer_trace.txt" in record.message for record in warnings)
