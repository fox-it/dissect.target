from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    import pytest
    from flow.record import Record

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native Windows 9.8.5/Linux 8.1.1 excerpts: completed transfers, manual cancel, then network loss.
# Windows uses BOM-less UTF-16LE; Linux uses UTF-8 and the opposite transfer direction.
NATIVE_WINDOWS_TEXT = (
    "File Manager\t2026-12-08, 17:27\tstart \tupload  \t'win_O'Brien.txt' (~0 B out of 30 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tupload  \t'win_O'Brien.txt' (~30 B out of 30 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'café_日本語.txt' (~0 B out of 40 B)\n"
    "File Manager\t2026-12-08, 17:27\tstart \tdownload\t'one mebibyte.bin' (~0 B out of 1024.00 KiB)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'café_日本語.txt' (~40 B out of 40 B)\n"
    "File Manager\t2026-12-08, 17:27\tfinish\tdownload\t'one mebibyte.bin' (~1024.00 KiB out of 1024.00 KiB)\n"
    "File Manager\t2026-12-08, 18:48\tstart \tdownload\t"
    "'lab-random-256MiB-interrupt.bin' (~0 B out of 256.00 MiB)\n"
    "File Manager\t2026-12-08, 18:49\tcancel\tdownload\t"
    "'lab-random-256MiB-interrupt.bin' (~115.19 MiB out of 256.00 MiB)\n"
    "File Manager\t2026-12-08, 19:04\tstart \tdownload\t"
    "'lab-random-256MiB-network-drop.bin' (~0 B out of 256.00 MiB)\n"
)
NATIVE_LINUX_TEXT = (
    NATIVE_WINDOWS_TEXT.replace("\tupload  \t", "\tUPLOAD\t")
    .replace("\tdownload\t", "\tupload  \t")
    .replace("\tUPLOAD\t", "\tdownload\t")
)


def _assert_native_transfers(records: list[Record], upload_direction: str) -> None:
    # Network loss emitted no terminal row; preserve that absence and the rounded sizes.
    assert [
        (record.status, str(record.filename), record.transferred_size, record.total_size) for record in records
    ] == [
        ("start", "win_O'Brien.txt", "~0 B", "30 B"),
        ("finish", "win_O'Brien.txt", "~30 B", "30 B"),
        ("start", "café_日本語.txt", "~0 B", "40 B"),
        ("start", "one mebibyte.bin", "~0 B", "1024.00 KiB"),
        ("finish", "café_日本語.txt", "~40 B", "40 B"),
        ("finish", "one mebibyte.bin", "~1024.00 KiB", "1024.00 KiB"),
        ("start", "lab-random-256MiB-interrupt.bin", "~0 B", "256.00 MiB"),
        ("cancel", "lab-random-256MiB-interrupt.bin", "~115.19 MiB", "256.00 MiB"),
        ("start", "lab-random-256MiB-network-drop.bin", "~0 B", "256.00 MiB"),
    ]
    assert all(record.method == "File Manager" for record in records)
    assert {record.direction for record in records[:2]} == {upload_direction}
    assert {record.direction for record in records[2:]} == (
        {"download"} if upload_direction == "upload" else {"upload"}
    )
    assert records[0].ts == datetime(2026, 12, 8, 17, 27, tzinfo=timezone.utc)
    assert records[-2].ts == datetime(2026, 12, 8, 18, 49, tzinfo=timezone.utc)
    assert records[-1].ts == datetime(2026, 12, 8, 19, 4, tzinfo=timezone.utc)


def test_anydesk_filetransfer_native_windows(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    fs_win.map_file_fh(
        "Users/John/AppData/Roaming/AnyDesk/file_transfer_trace.txt",
        BytesIO(NATIVE_WINDOWS_TEXT.encode("utf-16-le")),
    )
    target_win_users.add_plugin(AnydeskPlugin)

    _assert_native_transfers(list(target_win_users.anydesk.filetransfer()), "upload")


def test_anydesk_filetransfer_native_linux(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    fs_unix.map_file_fh("/etc/anydesk/file_transfer_trace.txt", BytesIO(NATIVE_LINUX_TEXT.encode()))
    target_unix_users.add_plugin(AnydeskPlugin)

    _assert_native_transfers(list(target_unix_users.anydesk.filetransfer()), "download")


def test_anydesk_filetransfer_clipboard_padding(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    line = "Clipboard\t \t2026-12-08, 17:27\tstart \tdownload\t'O'Brien.txt' (~0 B out of 44 B)"
    fs_win.map_file_fh("ProgramData/AnyDesk/file_transfer_trace.txt", BytesIO(line.encode("utf-16-le")))
    target_win_users.add_plugin(AnydeskPlugin)

    (record,) = target_win_users.anydesk.filetransfer()

    assert record.method == "Clipboard"
    assert record.filename == "O'Brien.txt"
    assert record.message == line.replace("\t", " ")


def test_anydesk_filetransfer_custom_windows_paths(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    line = NATIVE_WINDOWS_TEXT.splitlines(keepends=True)[4]
    paths = {
        "ProgramData/AnyDesk/ad_custom/file_transfer_trace.txt": "utf-16",
        "Users/John/AppData/Roaming/AnyDesk/ad_custom/file_transfer_trace.txt": "utf-8-sig",
    }
    for path, encoding in paths.items():
        fs_win.map_file_fh(path, BytesIO(line.encode(encoding)))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.filetransfer())

    assert {(str(record.source).replace("\\", "/"), record.username) for record in records} == {
        ("sysvol/ProgramData/AnyDesk/ad_custom/file_transfer_trace.txt", None),
        ("C:/Users/John/AppData/Roaming/AnyDesk/ad_custom/file_transfer_trace.txt", "John"),
    }
    assert all(record.filename == "café_日本語.txt" for record in records)


def test_anydesk_filetransfer_unix_user_paths(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    line = NATIVE_LINUX_TEXT.splitlines(keepends=True)[4].encode()
    paths = ["/root/.anydesk/file_transfer_trace.txt", "/root/.anydesk_ad_custom/file_transfer_trace.txt"]
    for path in paths:
        fs_unix.map_file_fh(path, BytesIO(line))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.filetransfer())

    assert {str(record.source) for record in records} == set(paths)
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
    valid = NATIVE_WINDOWS_TEXT.splitlines()[0]
    data = "\n".join([valid, *malformed, valid]).encode("utf-16-le")
    fs_win.map_file_fh("ProgramData/AnyDesk/file_transfer_trace.txt", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.filetransfer())

    assert [record.filename for record in records] == ["win_O'Brien.txt", "win_O'Brien.txt"]
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert len(warnings) == len(malformed)
    assert all("file_transfer_trace.txt" in record.message for record in warnings)
