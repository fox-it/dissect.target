from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native logs from controlled Windows Sandbox AnyDesk 9.8.5 and Linux AnyDesk 8.1.1 peers on 2026-12-08.
# A manual incoming request was accepted on Windows at 17:26 UTC. Windows then authenticated to Linux
# with an unattended password at 17:34 and reconnected using the saved token at 17:35.
# Only request logs are reproduced; these contain authorization labels, not passwords or token material.
# Windows source: lab/extended/windows-output/user/connection_trace.txt (UTF-16LE, no BOM, CRLF).
# Linux source: lab/extended/linux-snapshots/token-auth/etc/anydesk/connection_trace.txt (UTF-8, no BOM, CRLF).
NATIVE_WINDOWS_AUTH = (
    "Incoming    2026-12-08, 17:26    User                              764203166    764203166\r\n"
    "Outgoing    2026-12-08, 17:34    Passwd                            764203166    764203166\r\n"
    "Outgoing    2026-12-08, 17:35    Token                             764203166    764203166\r\n"
).encode("utf-16-le")
NATIVE_LINUX_AUTH = (
    b"Outgoing    2026-12-08, 17:26    User                              444856051    444856051\r\n"
    b"Incoming    2026-12-08, 17:34    Passwd                            444856051    444856051\r\n"
    b"Incoming    2026-12-08, 17:35    Token                             444856051    444856051\r\n"
)


def test_anydesk_native_windows_password_and_token(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    assert hashlib.sha256(NATIVE_WINDOWS_AUTH).hexdigest() == (
        "e8d111392963e8e01a03a8bba58e8e2c1d95e66eea621400efb37b7c700ac775"
    )
    path = "Users/John/AppData/Roaming/AnyDesk/connection_trace.txt"
    fs_win.map_file_fh(path, BytesIO(NATIVE_WINDOWS_AUTH))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.connections())

    assert len(records) == 3
    assert [record.ts for record in records] == [
        datetime(2026, 12, 8, 17, 26, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 34, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 35, tzinfo=timezone.utc),
    ]
    assert [record.authorization for record in records] == ["User", "Passwd", "Token"]
    assert [record.direction for record in records] == ["Incoming", "Outgoing", "Outgoing"]
    assert all(record.remote_alias == record.remote_id == "764203166" for record in records)
    assert [record.message for record in records] == NATIVE_WINDOWS_AUTH.decode("utf-16-le").splitlines()
    assert all(record.source == f"C:/{path}" for record in records)
    user = target_win_users.user_details.find(username="John").user
    assert all(record.username == user.name for record in records)
    assert all(record.user_id == user.sid for record in records)
    assert all(record.user_home == user.home for record in records)


def test_anydesk_native_linux_password_and_token(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    assert hashlib.sha256(NATIVE_LINUX_AUTH).hexdigest() == (
        "d51a48a93a6ba4b11f9686801926c078389e95ada20a57d3c67ac3b14f1b331d"
    )
    path = "/etc/anydesk/connection_trace.txt"
    fs_unix.map_file_fh(path, BytesIO(NATIVE_LINUX_AUTH))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.connections())

    assert len(records) == 3
    assert [record.ts for record in records] == [
        datetime(2026, 12, 8, 17, 26, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 34, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 35, tzinfo=timezone.utc),
    ]
    assert [record.authorization for record in records] == ["User", "Passwd", "Token"]
    assert [record.direction for record in records] == ["Outgoing", "Incoming", "Incoming"]
    assert all(record.remote_alias == record.remote_id == "444856051" for record in records)
    assert [record.message for record in records] == NATIVE_LINUX_AUTH.decode("utf-8").splitlines()
    assert all(record.source == path for record in records)
    assert all(record.username is None and record.user_id is None and record.user_home is None for record in records)
