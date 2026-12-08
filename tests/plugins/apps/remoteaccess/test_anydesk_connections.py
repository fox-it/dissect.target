from __future__ import annotations

import codecs
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Synthetic identifiers, using the published connection_trace.txt format:
# https://github.com/AndrewRathbun/DFIRArtifactMuseum/blob/main/Windows/AnyDesk/connection_trace.txt
CONNECTION_LINE = "Incoming 2025-01-01, 13:37 User remote@ad 1234567890"


@pytest.mark.parametrize(
    ("encoding", "bom"),
    [
        ("utf-8", b""),
        ("utf-8", codecs.BOM_UTF8),
        ("utf-16-le", b""),
        ("utf-16-le", codecs.BOM_UTF16_LE),
        ("utf-16-be", codecs.BOM_UTF16_BE),
    ],
)
def test_anydesk_connections_encoding(
    target_win_users: Target, fs_win: VirtualFilesystem, encoding: str, bom: bytes
) -> None:
    # UTF-16LE occurs in native logs; the museum's published sample is UTF-8.
    # https://groups.google.com/g/wazuh/c/lFq5C3NIsVI
    line = "Outgoing\t2025-01-01, 13:37\tToken\tCafé Lab\t1234567890"
    data = bom + f"  {line}  \r\n\r\n".encode(encoding)
    fs_win.map_file_fh("ProgramData/AnyDesk/connection_trace.txt", BytesIO(data))

    target_win_users.add_plugin(AnydeskPlugin)
    records = list(target_win_users.anydesk.connections())

    assert len(records) == 1
    record = records[0]
    assert record.ts == datetime(2025, 1, 1, 13, 37, tzinfo=timezone.utc)
    assert record.direction == "Outgoing"
    assert record.authorization == "Token"
    assert record.remote_alias == "Café Lab"
    assert record.remote_id == "1234567890"
    assert record.message == line
    assert record.source == "sysvol/ProgramData/AnyDesk/connection_trace.txt"
    assert record.username is None
    assert record.user_id is None
    assert record.user_home is None


def test_anydesk_connections_preserve_authorization(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    # These are request/authentication values, not proof of an established session.
    # https://www.sophos.com/en-us/blog/dont-get-mad-get-wise
    authorizations = ["User", "REJECTED", "Passwd", "Token", "FutureAuth"]
    lines = [f"Incoming 2025-01-01, 13:37 {value} 123456789 123456789" for value in authorizations]
    fs_win.map_file_fh("ProgramData/AnyDesk/connection_trace.txt", BytesIO("\n".join(lines).encode()))

    target_win_users.add_plugin(AnydeskPlugin)
    records = list(target_win_users.anydesk.connections())

    assert [record.authorization for record in records] == authorizations
    assert [record.message for record in records] == lines
    assert all(record.direction == "Incoming" for record in records)
    assert all(record.remote_alias == "123456789" and record.remote_id == "123456789" for record in records)


@pytest.mark.parametrize(
    ("path", "username"),
    [
        ("ProgramData/AnyDesk/connection_trace.txt", None),
        ("ProgramData/AnyDesk/ad_test/connection_trace.txt", None),
        ("ProgramData/AnyDesk/ad_test_msi/connection_trace.txt", None),
        ("Documents and Settings/Public/AnyDesk/connection_trace.txt", None),
        ("Documents and Settings/Public/AnyDesk/ad_test/connection_trace.txt", None),
        ("Users/John/AppData/Roaming/AnyDesk/connection_trace.txt", "John"),
        ("Users/John/AppData/Roaming/AnyDesk/ad_test/connection_trace.txt", "John"),
        ("Users/John/AppData/Roaming/AnyDesk/ad_test_msi/connection_trace.txt", "John"),
        ("Users/John/AppData/AnyDesk/connection_trace.txt", "John"),
    ],
)
def test_anydesk_connections_windows_paths(
    target_win_users: Target, fs_win: VirtualFilesystem, path: str, username: str | None
) -> None:
    fs_win.map_file_fh(path, BytesIO(CONNECTION_LINE.encode()))

    # A connection log alone must make the plugin compatible.
    target_win_users.add_plugin(AnydeskPlugin)
    records = list(target_win_users.anydesk.connections())

    assert len(records) == 1
    record = records[0]
    assert record.message == CONNECTION_LINE
    assert record.username == username
    if username:
        user = target_win_users.user_details.find(username=username).user
        assert record.user_id == user.sid
        assert record.user_home == user.home
        assert record.source == f"C:/{path}"
    else:
        assert record.user_id is None
        assert record.user_home is None
        assert record.source == f"sysvol/{path}"


@pytest.mark.parametrize(
    ("path", "username"),
    [
        ("/etc/anydesk/connection_trace.txt", None),
        ("/etc/anydesk_ad_test/connection_trace.txt", None),
        ("/root/.anydesk/connection_trace.txt", "root"),
        ("/root/.anydesk_ad_test/connection_trace.txt", "root"),
    ],
)
def test_anydesk_connections_unix_paths(
    target_unix_users: Target, fs_unix: VirtualFilesystem, path: str, username: str | None
) -> None:
    fs_unix.map_file_fh(path, BytesIO(CONNECTION_LINE.encode()))

    target_unix_users.add_plugin(AnydeskPlugin)
    records = list(target_unix_users.anydesk.connections())

    assert len(records) == 1
    record = records[0]
    assert record.source == path
    assert record.username == username
    if username:
        assert record.user_id == "0"
        assert record.user_home == "/root"
    else:
        assert record.user_id is None
        assert record.user_home is None


def test_anydesk_connections_skip_malformed(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    lines = [
        CONNECTION_LINE,
        "not a connection record",
        "Incoming 2025-02-30, 13:37 User remote@ad 1234567890",
        "Incoming 2025-01-01, 25:37 User remote@ad 1234567890",
        "Incoming 2025-01-01, 13:37 User",
        "Incoming 2025-01-01, 13:37 User 1234567890",
        "Incoming 2025-01-01, 13:37 User    1234567890",
        "Incoming 2025-01-01, 13:37 User\t\t\t1234567890",
        "Outgoing 2025-01-01, 13:38 REJECTED remote@ad 1234567890",
    ]
    fs_win.map_file_fh("ProgramData/AnyDesk/connection_trace.txt", BytesIO("\n".join(lines).encode()))

    target_win_users.add_plugin(AnydeskPlugin)
    records = list(target_win_users.anydesk.connections())

    assert [record.message for record in records] == [lines[0], lines[-1]]
    assert records[-1].ts == datetime(2025, 1, 1, 13, 38, tzinfo=timezone.utc)
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert len(warnings) == 7
    assert all("connection_trace.txt" in record.message for record in warnings)
