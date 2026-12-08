from __future__ import annotations

import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.filesystem import VirtualFilesystem
from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.target import Target


# Native Windows 9.8.5 and Linux 8.1.1 chat captures.
WINDOWS_CHAT = (
    "\r\n------ 2026-12-08, 17:03 ------\r\nMe: hi\r\n\r\n------ 2026-12-08, 17:05 ------\r\nMe: ok\r\n-: ja\r\n"
).encode("utf-16-le")
LINUX_CHAT = b"\n------ 2026-12-08, 17:03 ------\n-: hi\n"
CUSTOM_CONFIG = b"ad.privacy.chat.path=C:\\\\AnyDeskLab\\\\CustomChat\r\nad.privacy.chat.path_cfg=2\r\n"
CUSTOM_CHAT = "\r\n------ 2026-12-08, 17:28 ------\r\n-: custom-path café 日本語\r\n".encode("utf-16-le")


def test_anydesk_chat_windows_blocks(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    path = "Users/John/AppData/Roaming/AnyDesk/chat/1611609953.txt"
    fs_win.map_file_fh(path, BytesIO(WINDOWS_CHAT))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert [record.block_ts for record in records] == [
        datetime(2026, 12, 8, 17, 3, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 5, tzinfo=timezone.utc),
    ]
    # "ja" was sent at 17:06, but remains in the 17:05 block.
    assert [record.message for record in records] == ["Me: hi", "Me: ok\n-: ja"]
    assert all(record.remote_id == "1611609953" for record in records)
    assert all(not hasattr(record, "ts") for record in records)
    assert all(record.source == f"C:/{path}" and record.username == "John" for record in records)


def test_anydesk_chat_linux_nested_directory(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    path = "/root/.anydesk/AnyDesk/chat/1305176269.txt"
    fs_unix.map_file_fh(path, BytesIO(LINUX_CHAT))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.chat())

    assert len(records) == 1
    record = records[0]
    assert record.block_ts == datetime(2026, 12, 8, 17, 3, tzinfo=timezone.utc)
    assert record.message == "-: hi"
    assert record.remote_id == "1305176269"
    assert record.source == path
    assert record.username == "root"


def test_anydesk_chat_custom_directory(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    fs_win.map_file_fh("Users/John/AppData/Roaming/AnyDesk/user.conf", BytesIO(CUSTOM_CONFIG))
    fs_win.map_file_fh("AnyDeskLab/CustomChat/764203166.txt", BytesIO(CUSTOM_CHAT))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    record = records[0]
    assert record.block_ts == datetime(2026, 12, 8, 17, 28, tzinfo=timezone.utc)
    assert record.remote_id == "764203166"
    assert record.message == "-: custom-path café 日本語"
    assert record.source == "C:/AnyDeskLab/CustomChat/764203166.txt"
    user = target_win_users.user_details.find(username="John").user
    assert record.username == user.name
    assert record.user_id == user.sid
    assert record.user_home == user.home


def test_anydesk_chat_preserves_malformed_blocks(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    header = "------ 2026-10-04, 05:35 ------"
    preamble = "Unrecognized preamble\n  keep indentation  "
    message = "Me: First line\n  indented continuation  \n\n-: Reply"
    malformed = "------ 2026-02-30, 05:40 ------\n-: Preserve this message"
    text = (
        f"{preamble}\n{header}\n{header}\n{message}\n{malformed}\n"
        "------ 2026-10-04, 06:12 ------\nMe: Later\n------ 2026-10-04, 06:13 ------\n"
    )
    fs_win.map_file_fh("ProgramData/AnyDesk/chat/unknown-peer.txt", BytesIO(text.encode()))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.chat())

    assert [record.message for record in records] == [preamble, message, malformed, "Me: Later"]
    assert [record.block_ts for record in records] == [
        None,
        datetime(2026, 10, 4, 5, 35, tzinfo=timezone.utc),
        None,
        datetime(2026, 10, 4, 6, 12, tzinfo=timezone.utc),
    ]
    assert all(record.remote_id is None and record.username is None for record in records)
    assert len([record for record in caplog.records if record.levelno == logging.WARNING]) == 1


def test_anydesk_chat_disabled_custom_path(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    configured_path = "C:\\AnyDeskLab\\Café = 文件".replace("\\", "\\\\")
    config = f"ad.privacy.chat.path={configured_path}\nad.privacy.chat.path_cfg=0\n"
    fs_win.map_file_fh("Users/John/AppData/Roaming/AnyDesk/ad_custom/user.conf", BytesIO(config.encode()))
    fs_win.map_file_fh("AnyDeskLab/Café = 文件/123456789.txt", BytesIO(LINUX_CHAT))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == "C:/AnyDeskLab/Café = 文件/123456789.txt"
    assert records[0].username == "John"


def test_anydesk_chat_configured_unix_path(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    config = b"ad.privacy.chat.path_cfg=1\nad.privacy.chat.path=/var/log/Chat = captures\n"
    fs_unix.map_file_fh("/root/.anydesk/user.conf", BytesIO(config))
    fs_unix.map_file_fh("/var/log/Chat = captures/123456789.txt", BytesIO(LINUX_CHAT))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == "/var/log/Chat = captures/123456789.txt"
    assert records[0].username == "root"


@pytest.mark.parametrize("configured_path", ["CustomChat", "C:CustomChat", "\\CustomChat"])
def test_anydesk_chat_ignores_relative_paths(
    target_win_users: Target, fs_win: VirtualFilesystem, configured_path: str
) -> None:
    directory = "Users/John/AppData/Roaming/AnyDesk"
    fs_win.map_file_fh(f"{directory}/user.conf", BytesIO(f"ad.privacy.chat.path={configured_path}\n".encode()))
    fs_win.map_file_fh(f"{directory}/chat/123456789.txt", BytesIO(LINUX_CHAT))
    fs_win.map_file_fh(f"{directory}/CustomChat/999999999.txt", BytesIO(LINUX_CHAT))
    fs_win.map_file_fh("CustomChat/999999999.txt", BytesIO(LINUX_CHAT))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == f"C:/{directory}/chat/123456789.txt"


@pytest.mark.parametrize("mapped", [False, True])
def test_anydesk_chat_unc_uses_target_filesystem(
    target_win_users: Target, fs_win: VirtualFilesystem, mapped: bool
) -> None:
    directory = "Users/John/AppData/Roaming/AnyDesk"
    configured_path = "\\\\example.invalid\\share\\Chat".replace("\\", "\\\\")
    fs_win.map_file_fh(f"{directory}/user.conf", BytesIO(f"ad.privacy.chat.path={configured_path}\n".encode()))
    fs_win.map_file_fh(f"{directory}/chat/123456789.txt", BytesIO(LINUX_CHAT))
    if mapped:
        share_fs = VirtualFilesystem(case_sensitive=False, sep="\\")
        share_fs.map_file_fh("Chat/999999999.txt", BytesIO(LINUX_CHAT))
        target_win_users.fs.mount("\\\\example.invalid\\share", share_fs)
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert {record.remote_id for record in records} == ({"123456789", "999999999"} if mapped else {"123456789"})
    assert all(record.username == "John" for record in records)
