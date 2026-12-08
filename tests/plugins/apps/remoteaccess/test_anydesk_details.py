from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin
from tests._utils import absolute_path

if TYPE_CHECKING:
    from flow.record import Record

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


DETAIL_FIELDS = (
    "event_type",
    "remote_id",
    "remote_ip",
    "remote_port",
    "relay_id",
    "remote_fingerprint",
)


def _map_trace(fs_win: VirtualFilesystem, messages: list[str]) -> None:
    lines = [f"info 2024-12-31 13:37:29.425 lsvc 1234 1337 21 {message}\n" for message in messages]
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO("".join(lines).encode()))


def _assert_no_details(record: Record) -> None:
    for field in DETAIL_FIELDS:
        assert getattr(record, field) is None, (field, record.message)


@pytest.mark.parametrize(
    ("message", "remote_id", "fingerprint"),
    [
        ("Client-ID: 442226597 (FPR: 8e28a2a25b30).", "442226597", "8e28a2a25b30"),
        ("Client-ID: 3015365 (test-client@ad) (FPR: ae0aaa3a7e5d).", "3015365", "ae0aaa3a7e5d"),
        ("Client-ID: 1312001388 (FPR: 62cf8d944a69)", "1312001388", "62cf8d944a69"),
    ],
)
def test_anydesk_trace_peer_identity(
    target_win_users: Target,
    fs_win: VirtualFilesystem,
    message: str,
    remote_id: str,
    fingerprint: str,
) -> None:
    _map_trace(fs_win, [f"anynet.any_socket - {message}"])
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 1
    record = records[0]
    assert record.event_type == "peer_identity"
    assert record.remote_id == remote_id
    assert record.remote_fingerprint == fingerprint
    assert record.remote_ip is None
    assert record.remote_port is None
    assert record.relay_id is None
    assert record.ts == datetime(2024, 12, 31, 13, 37, 29, 425000, tzinfo=timezone.utc)
    assert record.message == f"info lsvc 1234 1337 21 anynet.any_socket - {message}"
    assert record.source == "sysvol/ProgramData/AnyDesk/ad.trace"


@pytest.mark.parametrize(
    ("endpoint", "remote_ip", "remote_port"),
    [
        ("192.0.2.21:59562", "192.0.2.21", 59562),
        ("[2001:db8::21]:443", "2001:db8::21", 443),
        ("10.20.30.40:65535", "10.20.30.40", 65535),
    ],
)
def test_anydesk_trace_peer_login(
    target_win_users: Target,
    fs_win: VirtualFilesystem,
    endpoint: str,
    remote_ip: str,
    remote_port: int,
) -> None:
    message = f"anynet.any_socket - Logged in from {endpoint} on relay 80e496c0."
    _map_trace(fs_win, [message])
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 1
    record = records[0]
    assert record.event_type == "peer_login"
    assert str(record.remote_ip) == remote_ip
    assert record.remote_port == remote_port
    assert record.relay_id == "80e496c0"
    assert record.remote_id is None
    assert record.remote_fingerprint is None
    assert record.message == f"info lsvc 1234 1337 21 {message}"


@pytest.mark.parametrize(
    "message",
    [
        "anynet.relay_conn - External address: 192.0.2.123:50831.",
        "anynet.connection_mgr - New user data. Client-ID: 294433414.",
        "anynet.relay_connector - Connecting to relay 192.0.2.55:443 (1/1)",
        "app.named_process_starter - Starting control process in session 1.",
        "anynet.relay_conn - Client-ID: 442226597 (FPR: 8e28a2a25b30).",
        "anynet.relay_conn - Logged in from 192.0.2.21:59562 on relay 80e496c0.",
        "anynet.any_socket - New user data. Client-ID: 442226597 (FPR: 8e28a2a25b30).",
        "anynet.any_socket - Client-ID: unknown (FPR: 8e28a2a25b30).",
        "anynet.any_socket - Client-ID: 442226597 (FPR: not-hex).",
        "anynet.any_socket - Client-ID: 442226597.",
        "anynet.any_socket - Logged in from 999.0.2.21:59562 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 192.0.2.21:65536 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 192.0.2.21:-1 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 192.0.2.21:invalid on relay 80e496c0.",
        "anynet.any_socket - Logged in from 192.0.2.21 on relay 80e496c0.",
        "anynet.any_socket - Logged in from [2001:db8::zz]:443 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 2001:db8::21:443 on relay 80e496c0.",
        "anynet.any_socket - Logged in from peer.example:443 on relay 80e496c0.",
        "main - Quoted anynet.any_socket - Client-ID: 442226597 (FPR: 8e28a2a25b30).",
        "main - Unrelated message with 192.0.2.21 and Client-ID: 442226597.",
    ],
)
def test_anydesk_trace_no_unsupported_attribution(
    target_win_users: Target, fs_win: VirtualFilesystem, message: str
) -> None:
    _map_trace(fs_win, [message])
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 1
    assert records[0].message == f"info lsvc 1234 1337 21 {message}"
    _assert_no_details(records[0])


def test_anydesk_trace_details_do_not_propagate_between_lines(
    target_win_users: Target, fs_win: VirtualFilesystem
) -> None:
    _map_trace(
        fs_win,
        [
            "anynet.any_socket - Client-ID: 442226597 (FPR: 8e28a2a25b30).",
            "anynet.any_socket - Client-ID: 1312001388 (FPR: 62cf8d944a69).",
            "anynet.any_socket - Logged in from 192.0.2.21:59562 on relay 80e496c0.",
            "anynet.any_socket - Unrelated message.",
        ],
    )
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 4
    assert records[0].remote_id == "442226597"
    assert records[1].remote_id == "1312001388"
    assert records[0].remote_ip is None
    assert records[1].remote_ip is None
    assert str(records[2].remote_ip) == "192.0.2.21"
    assert records[2].remote_id is None
    assert records[2].remote_fingerprint is None
    _assert_no_details(records[3])


def test_anydesk_trace_fixture_has_no_remote_peers(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    fs_win.map_file(
        "ProgramData/AnyDesk/ad.trace",
        absolute_path("_data/plugins/apps/remoteaccess/anydesk/Another.trace"),
    )
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 419
    for record in records:
        _assert_no_details(record)


def test_anydesk_remoteaccess_namespace(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    """New records are discoverable through the grouped namespace, including the Unix service trace path."""
    fs_unix.map_file_fh(
        "/etc/anydesk/connection_trace.txt",
        BytesIO(b"Incoming 2025-01-01, 13:37 User remote@ad 123456789\n"),
    )
    fs_unix.map_file_fh(
        "/etc/anydesk/chat/123456789.txt",
        BytesIO(b"------ 2025-01-01, 13:37 ------\nMe: Hello\n"),
    )
    fs_unix.map_file_fh(
        "/var/log/anydesk.trace",
        BytesIO(
            b"info 2025-01-01 13:37:29.425 lsvc 1234 1337 "
            b"anynet.any_socket - Logged in from 192.0.2.21:443 on relay 80e496c0.\n"
        ),
    )

    assert len(list(target_unix_users.anydesk())) == 3
    connections = list(target_unix_users.remoteaccess.connections())
    chat = list(target_unix_users.remoteaccess.chat())
    logs = list(target_unix_users.remoteaccess.logs())
    assert len(connections) == len(chat) == len(logs) == 1
    assert connections[0].remote_id == chat[0].remote_id == "123456789"
    assert str(logs[0].remote_ip) == "192.0.2.21"
