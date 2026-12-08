from __future__ import annotations

import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Except for the explicitly marked native Linux regression, these fixtures are synthetic.
# The block format
# and localized sender labels are described in this Windows AnyDesk 9.8.0 study:
# https://zenn.dev/attack_anatomy/articles/a12be2fc6d9cf9
# A heading can cover multiple messages without individual message timestamps.
# Documented chat locations and accumulation across sessions:
# https://support.anydesk.com/docs/chat
# Encoding variants below exercise decoding support; they do not establish which
# encodings, BOMs, or multiline conventions all AnyDesk versions produce.
HEADER = "------ 2026-10-04, 05:35 ------"


@pytest.mark.parametrize(
    ("path", "expected_source", "is_user"),
    [
        (
            "ProgramData/AnyDesk/chat/123456789.txt",
            "sysvol/ProgramData/AnyDesk/chat/123456789.txt",
            False,
        ),
        (
            "ProgramData/AnyDesk/ad_custom/chat/123456789.txt",
            "sysvol/ProgramData/AnyDesk/ad_custom/chat/123456789.txt",
            False,
        ),
        (
            "Users/John/AppData/Roaming/AnyDesk/chat/123456789.txt",
            "C:/Users/John/AppData/Roaming/AnyDesk/chat/123456789.txt",
            True,
        ),
        (
            "Users/John/AppData/Roaming/AnyDesk/ad_custom/chat/123456789.txt",
            "C:/Users/John/AppData/Roaming/AnyDesk/ad_custom/chat/123456789.txt",
            True,
        ),
        (
            "Users/John/AppData/Roaming/AnyDesk/ad_custom_msi/chat/123456789.txt",
            "C:/Users/John/AppData/Roaming/AnyDesk/ad_custom_msi/chat/123456789.txt",
            True,
        ),
    ],
)
def test_anydesk_chat_standalone_windows(
    target_win_users: Target,
    fs_win: VirtualFilesystem,
    path: str,
    expected_source: str,
    is_user: bool,
) -> None:
    """Chat files alone make the plugin compatible, with their original user context."""
    fs_win.map_file_fh(path, BytesIO(f"{HEADER}\nMe: Hello\n".encode()))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())
    assert len(records) == 1
    record = records[0]
    assert record.block_ts == datetime(2026, 10, 4, 5, 35, tzinfo=timezone.utc)
    assert record.remote_id == "123456789"
    assert record.message == "Me: Hello"
    assert record.source == expected_source

    if is_user:
        user = target_win_users.user_details.find(username="John").user
        assert record.username == user.name
        assert record.user_id == user.sid
        assert record.user_home == user.home
    else:
        assert record.username is None
        assert record.user_id is None
        assert record.user_home is None


@pytest.mark.parametrize("directory", [".anydesk", ".AnyDesk", ".anydesk_ad_custom", ".AnyDesk-ad_custom"])
def test_anydesk_chat_unix_locations(target_unix_users: Target, fs_unix: VirtualFilesystem, directory: str) -> None:
    path = f"/root/{directory}/chat/123456789.txt"
    fs_unix.map_file_fh(path, BytesIO(f"{HEADER}\nMe: Hello\n".encode()))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.chat())
    assert len(records) == 1
    assert records[0].source == path
    assert records[0].remote_id == "123456789"
    assert records[0].username == "root"
    assert records[0].user_home == "/root"


def test_anydesk_chat_native_linux_nested_directory(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    # Exact UTF-8 bytes captured from AnyDesk Linux 8.1.1 after a rejected request with chat.
    # The default chat directory is nested under ~/.anydesk/AnyDesk, with case significant on Linux.
    data = b"\n------ 2026-12-08, 17:03 ------\n-: hi\n"
    path = "/root/.anydesk/AnyDesk/chat/1305176269.txt"
    fs_unix.map_file_fh(path, BytesIO(data))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.chat())

    assert len(records) == 1
    record = records[0]
    assert record.block_ts == datetime(2026, 12, 8, 17, 3, tzinfo=timezone.utc)
    assert record.message == "-: hi"
    assert record.remote_id == "1305176269"
    assert record.source == path
    assert record.username == "root"
    assert record.user_home == "/root"


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16-le", "utf-16"])
def test_anydesk_chat_encoding(target_win_users: Target, fs_win: VirtualFilesystem, encoding: str) -> None:
    text = f"{HEADER}\n自分: café 日本語\n"
    fs_win.map_file_fh("ProgramData/AnyDesk/chat/123456789.txt", BytesIO(text.encode(encoding)))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())
    assert len(records) == 1
    assert records[0].block_ts == datetime(2026, 10, 4, 5, 35, tzinfo=timezone.utc)
    assert records[0].message == "自分: café 日本語"


def test_anydesk_chat_preserves_blocks(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    first_message = "Me: First line: details\n  indented continuation  \n\n-: Reply\n自分: 日本語"
    second_message = "Me: After reconnect\n-: Another reply"
    text = f"\n{HEADER}\n\n{first_message}\n\n------ 2026-10-04, 06:12 ------\n{second_message}\n\n"
    fs_win.map_file_fh("ProgramData/AnyDesk/chat/123456789.txt", BytesIO(text.encode()))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())
    assert len(records) == 2
    assert [record.block_ts for record in records] == [
        datetime(2026, 10, 4, 5, 35, tzinfo=timezone.utc),
        datetime(2026, 10, 4, 6, 12, tzinfo=timezone.utc),
    ]
    assert [record.message for record in records] == [first_message, second_message]
    # No exact message timestamp or sender/direction inference is justified by
    # a shared time heading and client-localized labels.
    for record in records:
        assert not hasattr(record, "ts")
        assert not hasattr(record, "sender")
        assert not hasattr(record, "direction")


def test_anydesk_chat_preserves_malformed_blocks(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    preamble = "Unrecognized preamble\n  keep indentation  "
    malformed = "------ 2026-02-30, 05:40 ------\n-: Preserve this message"
    text = (
        f"{preamble}\n{HEADER}\nMe: Valid first block\n{malformed}\n"
        "------ 2026-10-04, 06:12 ------\nMe: Valid later block\n"
    )
    fs_win.map_file_fh("ProgramData/AnyDesk/chat/123456789.txt", BytesIO(text.encode()))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.chat())

    assert len(records) == 4
    assert [record.message for record in records] == [
        preamble,
        "Me: Valid first block",
        malformed,
        "Me: Valid later block",
    ]
    assert [record.block_ts for record in records] == [
        None,
        datetime(2026, 10, 4, 5, 35, tzinfo=timezone.utc),
        None,
        datetime(2026, 10, 4, 6, 12, tzinfo=timezone.utc),
    ]
    assert any(record.levelno == logging.WARNING for record in caplog.records)


def test_anydesk_chat_without_header_or_numeric_id(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    text = "Unknown layout\nName: Preserve the full text\n  final line  "
    fs_win.map_file_fh("ProgramData/AnyDesk/chat/unknown-peer.txt", BytesIO(f"\n{text}\n".encode()))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.chat())
    assert len(records) == 1
    assert records[0].block_ts is None
    assert records[0].remote_id is None
    assert records[0].message == text


@pytest.mark.parametrize("text", ["", "\n\n", f"{HEADER}\n\n------ 2026-10-04, 06:12 ------\n"])
def test_anydesk_chat_empty_blocks(target_win_users: Target, fs_win: VirtualFilesystem, text: str) -> None:
    fs_win.map_file_fh("ProgramData/AnyDesk/chat/123456789.txt", BytesIO(text.encode()))
    target_win_users.add_plugin(AnydeskPlugin)

    assert list(target_win_users.anydesk.chat()) == []
