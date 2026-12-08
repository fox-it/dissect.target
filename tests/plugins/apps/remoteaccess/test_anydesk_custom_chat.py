from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.filesystem import VirtualFilesystem
from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.target import Target


# Synthetic configuration and chat bytes. The keys and user.conf location are documented at:
# https://support.anydesk.com/docs/advanced-options
# https://www.cybertriage.com/blog/dfir-next-steps-suspicious-anydesk-use/
# Encoding variations test reader robustness; they do not establish native config encodings.
CHAT_BYTES = b"------ 2026-12-08, 18:15 ------\nMe: Custom directory\n"


@pytest.mark.parametrize(
    ("config_directory", "custom_directory", "encoding"),
    [
        ("Users/John/AppData/Roaming/AnyDesk", "AnyDeskLab/CustomChat", "utf-8"),
        ("Users/John/AppData/Roaming/AnyDesk", "AnyDeskLab/Chat = captures", "utf-8"),
        ("Users/John/AppData/Roaming/AnyDesk", "AnyDeskLab/CustomChat", "utf-16-le"),
        ("Users/John/AppData/Roaming/AnyDesk/ad_custom", "AnyDeskLab/CustomChat", "utf-8"),
    ],
)
def test_anydesk_custom_chat_user_config(
    target_win_users: Target,
    fs_win: VirtualFilesystem,
    config_directory: str,
    custom_directory: str,
    encoding: str,
) -> None:
    configured_path = "C:\\" + custom_directory.replace("/", "\\")
    config = f"ad.privacy.chat.path_cfg=2\nad.privacy.chat.path={configured_path}\n"
    fs_win.map_file_fh(f"{config_directory}/user.conf", BytesIO(config.encode(encoding)))
    fs_win.map_file_fh(f"{custom_directory}/123456789.txt", BytesIO(CHAT_BYTES))

    # There are no default chat or trace files: finding the configured directory enables the plugin.
    target_win_users.add_plugin(AnydeskPlugin)
    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    record = records[0]
    assert record.block_ts == datetime(2026, 12, 8, 18, 15, tzinfo=timezone.utc)
    assert record.remote_id == "123456789"
    assert record.message == "Me: Custom directory"
    assert record.source == f"C:/{custom_directory}/123456789.txt"
    user = target_win_users.user_details.find(username="John").user
    assert record.username == user.name
    assert record.user_id == user.sid
    assert record.user_home == user.home


def test_anydesk_custom_chat_default_directory_is_not_duplicated(
    target_win_users: Target, fs_win: VirtualFilesystem
) -> None:
    directory = "Users/John/AppData/Roaming/AnyDesk"
    config = "ad.privacy.chat.path_cfg=2\nad.privacy.chat.path=C:\\Users\\John\\AppData\\Roaming\\AnyDesk\\chat\n"
    fs_win.map_file_fh(f"{directory}/user.conf", BytesIO(config.encode()))
    fs_win.map_file_fh(f"{directory}/chat/123456789.txt", BytesIO(CHAT_BYTES))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == f"C:/{directory}/chat/123456789.txt"
    assert records[0].username == "John"


@pytest.mark.parametrize("mode", ["0", "1", "2"])
def test_anydesk_custom_chat_escaped_path_is_historical_hint(
    target_win_users: Target, fs_win: VirtualFilesystem, mode: str
) -> None:
    # Native Windows 9.8.5 user.conf escapes path separators as double backslashes.
    # Unicode and alternate logging modes remain synthetic edge cases.
    configured_path = "C:\\AnyDeskLab\\Café = 文件".replace("\\", "\\\\")
    config = f"ad.privacy.chat.path={configured_path}\nad.privacy.chat.path_cfg={mode}\n"
    fs_win.map_file_fh("Users/John/AppData/Roaming/AnyDesk/user.conf", BytesIO(config.encode()))
    fs_win.map_file_fh("AnyDeskLab/Café = 文件/123456789.txt", BytesIO(CHAT_BYTES))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == "C:/AnyDeskLab/Café = 文件/123456789.txt"
    assert records[0].username == "John"


def test_anydesk_custom_chat_absolute_unix_path(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    config = "ad.privacy.chat.path_cfg=2\nad.privacy.chat.path=/var/log/Chat = captures\n"
    fs_unix.map_file_fh("/root/.anydesk/user.conf", BytesIO(config.encode()))
    fs_unix.map_file_fh("/var/log/Chat = captures/123456789.txt", BytesIO(CHAT_BYTES))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == "/var/log/Chat = captures/123456789.txt"
    assert records[0].username == "root"
    assert records[0].user_id == "0"
    assert records[0].user_home == "/root"


@pytest.mark.parametrize("configured_path", ["CustomChat", "./CustomChat", "C:CustomChat", "\\CustomChat"])
def test_anydesk_custom_chat_does_not_guess_relative_windows_paths(
    target_win_users: Target, fs_win: VirtualFilesystem, configured_path: str
) -> None:
    directory = "Users/John/AppData/Roaming/AnyDesk"
    config = f"ad.privacy.chat.path_cfg=2\nad.privacy.chat.path={configured_path}\n"
    fs_win.map_file_fh(f"{directory}/user.conf", BytesIO(config.encode()))
    fs_win.map_file_fh(f"{directory}/chat/123456789.txt", BytesIO(CHAT_BYTES))
    fs_win.map_file_fh(f"{directory}/CustomChat/999999999.txt", BytesIO(CHAT_BYTES))
    fs_win.map_file_fh("CustomChat/999999999.txt", BytesIO(CHAT_BYTES))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == 1
    assert records[0].source == f"C:/{directory}/chat/123456789.txt"


@pytest.mark.parametrize("mapped", [False, True])
def test_anydesk_custom_chat_unc_uses_only_target_filesystem(
    target_win_users: Target, fs_win: VirtualFilesystem, mapped: bool
) -> None:
    directory = "Users/John/AppData/Roaming/AnyDesk"
    configured_path = "\\\\example.invalid\\share\\Chat".replace("\\", "\\\\")
    config = f"ad.privacy.chat.path_cfg=2\nad.privacy.chat.path={configured_path}\n"
    fs_win.map_file_fh(f"{directory}/user.conf", BytesIO(config.encode()))
    fs_win.map_file_fh(f"{directory}/chat/123456789.txt", BytesIO(CHAT_BYTES))
    if mapped:
        share_fs = VirtualFilesystem(case_sensitive=False, sep="\\")
        share_fs.map_file_fh("Chat/999999999.txt", BytesIO(CHAT_BYTES))
        target_win_users.fs.mount("\\\\example.invalid\\share", share_fs)
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())

    assert len(records) == (2 if mapped else 1)
    assert {record.remote_id for record in records} == ({"123456789", "999999999"} if mapped else {"123456789"})
    assert all(record.username == "John" for record in records)
