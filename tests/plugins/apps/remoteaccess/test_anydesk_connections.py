from __future__ import annotations

import codecs
import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native Windows 9.8.5 and Linux 8.1.1 connection logs.
WINDOWS_CONNECTIONS = (
    "Incoming    2026-12-08, 17:03    REJECTED                         1611609953    1611609953\r\n"
    "Incoming    2026-12-08, 17:05    User                             1611609953    1611609953\r\n"
).encode("utf-16-le")
WINDOWS_AUTH = (
    "Incoming    2026-12-08, 17:26    User                              764203166    764203166\r\n"
    "Outgoing    2026-12-08, 17:34    Passwd                            764203166    764203166\r\n"
    "Outgoing    2026-12-08, 17:35    Token                             764203166    764203166\r\n"
).encode("utf-16-le")
LINUX_AUTH = (
    b"Outgoing    2026-12-08, 17:26    User                              444856051    444856051\r\n"
    b"Incoming    2026-12-08, 17:34    Passwd                            444856051    444856051\r\n"
    b"Incoming    2026-12-08, 17:35    Token                             444856051    444856051\r\n"
)


@pytest.mark.parametrize(
    ("data", "minutes", "authorizations", "directions", "remote_id"),
    [
        (WINDOWS_CONNECTIONS, [3, 5], ["REJECTED", "User"], ["Incoming", "Incoming"], "1611609953"),
        (WINDOWS_AUTH, [26, 34, 35], ["User", "Passwd", "Token"], ["Incoming", "Outgoing", "Outgoing"], "764203166"),
    ],
    ids=["requests", "authentication"],
)
def test_anydesk_connections_windows(
    target_win_users: Target,
    fs_win: VirtualFilesystem,
    data: bytes,
    minutes: list[int],
    authorizations: list[str],
    directions: list[str],
    remote_id: str,
) -> None:
    path = "Users/John/AppData/Roaming/AnyDesk/connection_trace.txt"
    fs_win.map_file_fh(path, BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.connections())

    assert [record.ts for record in records] == [
        datetime(2026, 12, 8, 17, minute, tzinfo=timezone.utc) for minute in minutes
    ]
    assert [record.authorization for record in records] == authorizations
    assert [record.direction for record in records] == directions
    assert all(record.remote_alias == record.remote_id == remote_id for record in records)
    assert [record.message for record in records] == data.decode("utf-16-le").splitlines()
    assert all(record.source == f"C:/{path}" for record in records)
    user = target_win_users.user_details.find(username="John").user
    assert all(record.username == user.name and record.user_id == user.sid for record in records)
    assert all(record.user_home == user.home for record in records)


def test_anydesk_connections_linux(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    path = "/etc/anydesk/connection_trace.txt"
    fs_unix.map_file_fh(path, BytesIO(LINUX_AUTH))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.connections())

    assert [record.ts for record in records] == [
        datetime(2026, 12, 8, 17, minute, tzinfo=timezone.utc) for minute in (26, 34, 35)
    ]
    assert [record.authorization for record in records] == ["User", "Passwd", "Token"]
    assert [record.direction for record in records] == ["Outgoing", "Incoming", "Incoming"]
    assert all(record.remote_alias == record.remote_id == "444856051" for record in records)
    assert [record.message for record in records] == LINUX_AUTH.decode().splitlines()
    assert all(record.source == path and record.username is None for record in records)


@pytest.mark.parametrize(("encoding", "bom"), [("utf-8", codecs.BOM_UTF8), ("utf-16-be", codecs.BOM_UTF16_BE)])
def test_anydesk_connections_encoding(
    target_win_users: Target, fs_win: VirtualFilesystem, encoding: str, bom: bytes
) -> None:
    line = "Outgoing\t2025-01-01, 13:37\tFutureAuth\tCafé Lab\t1234567890"
    path = "ProgramData/AnyDesk/ad_custom/connection_trace.txt"
    fs_win.map_file_fh(path, BytesIO(bom + f"  {line}  \r\n\r\n".encode(encoding)))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.connections())

    assert len(records) == 1
    record = records[0]
    assert record.ts == datetime(2025, 1, 1, 13, 37, tzinfo=timezone.utc)
    assert record.direction == "Outgoing"
    assert record.authorization == "FutureAuth"
    assert record.remote_alias == "Café Lab"
    assert record.remote_id == "1234567890"
    assert record.message == line
    assert record.source == f"sysvol/{path}"
    assert record.username is None


def test_anydesk_connections_skip_malformed(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    lines = [
        "Incoming 2025-01-01, 13:37 User remote@ad 1234567890",
        "not a connection record",
        "Incoming 2025-02-30, 13:37 User remote@ad 1234567890",
        "Incoming 2025-01-01, 13:37 User 1234567890",
        "Outgoing 2025-01-01, 13:38 REJECTED remote@ad 1234567890",
    ]
    fs_win.map_file_fh("ProgramData/AnyDesk/connection_trace.txt", BytesIO("\n".join(lines).encode()))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.connections())

    assert [record.message for record in records] == [lines[0], lines[-1]]
    assert records[-1].ts == datetime(2025, 1, 1, 13, 38, tzinfo=timezone.utc)
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 3
    assert all("connection_trace.txt" in record.message for record in warnings)
