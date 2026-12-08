from __future__ import annotations

import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from flow.record import Record

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Selected records from controlled Windows 9.8.5 and Linux 8.1.1 captures (2026-12-08).
# Trace bytes retain native UTF-8 and line endings, including embedded dialog newlines.

NATIVE_ZERO_DESTINATION = (
    b"   info 2026-12-08 18:24:05.937       lsvc   6108   3732   32                      app.session - "
    b'1: Connecting to "0"\r\n'
    b"   info 2026-12-08 18:24:06.030       lsvc   6108   3732   33                anynet.any_socket - "
    b"Retrieval failed (anynet_invalid_cid).\r\n"
    b"  error 2026-12-08 18:24:06.030       lsvc   6108   3732   32                      app.session - "
    b"Net socket error: anynet_invalid_cid.\r\n"
    b"   info 2026-12-08 18:24:06.046      front   5812   5772                     gui.display_panel - "
    b"Showing the disconnect dialog (The address you have entered is invalid.\n"
    b"Please check for typing errors.).\r\n"
    b"   info 2026-12-08 18:24:06.062      front   5812   5912                  app.frontend_session - "
    b"Session stopped.\r\n"
)

NATIVE_OFFLINE_TARGET_REGISTRATION = (
    b"   info 2026-12-08 18:23:20.093       lsvc   6108   3732   10            anynet.connection_mgr - "
    b"Main relay connection established.\r\n"
    b"   info 2026-12-08 18:23:20.093       lsvc   6108   3732   10            anynet.connection_mgr - "
    b"New user data. Client-ID: 1248439820.\r\n"
)

NATIVE_OFFLINE_DESTINATION = (
    b"   info 2026-12-08 18:37:54.856       lsvc   6112   3828   33                      app.session - "
    b'1: Connecting to "1248439820"\r\n'
    b"   info 2026-12-08 18:37:54.981       lsvc   6112   3828   34                anynet.any_socket - "
    b"Client-ID: 1248439820 (FPR: 4b62cbfd3c79).\r\n"
    b"   info 2026-12-08 18:37:54.981       lsvc   6112   3828   34                anynet.any_socket - "
    b"Client appears to be offline.\r\n"
    b"   info 2026-12-08 18:37:54.981      front   3320   3268                     gui.display_panel - "
    b"Showing the disconnect dialog (This desk is not available.\n\n"
    b"Please make sure that AnyDesk is running on the remote device and it is connected to the internet.).\r\n"
    b"   info 2026-12-08 18:37:56.013       lsvc   6112   3828                       fiber.scheduler - "
    b"Fiber 37 (parent: 21 'ipc_connection') terminated.\r\n"
)

NATIVE_DIALOG_LINES = NATIVE_ZERO_DESTINATION.splitlines(keepends=True)[-3:-1]

NATIVE_FOLLOWING_RECORD = NATIVE_ZERO_DESTINATION.splitlines(keepends=True)[-1]

DIALOG_MESSAGE = (
    "info front 5812 5772 gui.display_panel - Showing the disconnect dialog "
    "(The address you have entered is invalid.\nPlease check for typing errors.)."
)

NATIVE_LINUX_SERVICE_TIMEOUT = (
    b"   info 2026-12-08 19:06:06.525       gsvc   main     27     27   64                anynet.any_socket - "
    b"Direct connection closed (errno_110).\n"
    b"   info 2026-12-08 19:06:06.525       gsvc   main     27     27   64                anynet.any_socket - "
    b"Send connection closed (direct).\n"
    b"  error 2026-12-08 19:06:06.525       gsvc   main     27     27   63                      app.session - "
    b"Net socket closed: errno_110.\n"
)

NATIVE_LINUX_USER_STOPPED = (
    b"   info 2026-12-08 19:06:06.533      front   ctrl    965    980               app.local_file_transfer - "
    b"File transfer stopped.\n"
    b"   info 2026-12-08 19:06:06.533      front   ctrl    965    980                  app.frontend_session - "
    b"Session stopped.\n"
)

NATIVE_WINDOWS_RECOVERY_CLOSURE = (
    b"   info 2026-12-08 19:11:00.722       lsvc   5244   5252   32                anynet.any_socket - "
    b"Direct connection closed (result_closed).\r\n"
    b"   info 2026-12-08 19:11:00.722       lsvc   5244   5252   32                anynet.any_socket - "
    b"Send connection closed (direct).\r\n"
    b"  error 2026-12-08 19:11:00.722       lsvc   5244   5252   31                      app.session - "
    b"Net socket closed: result_closed.\r\n"
    b"   info 2026-12-08 19:11:00.722       back   1864   1880                   app.backend_session - "
    b"The socket was closed remotely.\r\n"
    b"   info 2026-12-08 19:11:00.722       back   1864   2520                   app.backend_session - "
    b"The user has requested a connection quit.\r\n"
    b"   info 2026-12-08 19:11:00.723       back   1864   1828                   app.backend_session - "
    b"Session stopped.\r\n"
    b"   info 2026-12-08 19:11:00.724      lctrl   5248   3764               app.local_file_transfer - "
    b"File transfer stopped.\r\n"
)

PEER_FIELDS = ("event_type", "remote_id", "remote_ip", "remote_port", "relay_id", "remote_fingerprint")


def _map_trace(fs: VirtualFilesystem, messages: list[str]) -> None:
    data = "".join(f"info 2024-12-31 13:37:29.425 lsvc 1234 1337 21 {message}\n" for message in messages)
    fs.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data.encode()))


def _assert_no_peer_details(records: list[Record]) -> None:
    for record in records:
        for field in PEER_FIELDS:
            assert getattr(record, field) is None, (record.message, field)


def test_anydesk_trace_peer_identity(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    _map_trace(
        fs_win,
        [
            "anynet.any_socket - Client-ID: 3015365 (test-client@ad) (FPR: ae0aaa3a7e5d).",
            "anynet.any_socket - Client-ID: 1312001388 (FPR: 62cf8d944a69)",
            "anynet.any_socket - Unrelated message.",
        ],
    )
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert [(r.event_type, r.remote_id, r.remote_fingerprint) for r in records[:2]] == [
        ("peer_identity", "3015365", "ae0aaa3a7e5d"),
        ("peer_identity", "1312001388", "62cf8d944a69"),
    ]
    assert len(records) == 3
    assert all(r.remote_ip is None and r.remote_port is None and r.relay_id is None for r in records)
    _assert_no_peer_details(records[2:])


@pytest.mark.parametrize(
    ("endpoint", "address", "port"),
    [("192.0.2.21:59562", "192.0.2.21", 59562), ("[2001:db8::21]:443", "2001:db8::21", 443)],
)
def test_anydesk_trace_peer_login(
    target_win_users: Target, fs_win: VirtualFilesystem, endpoint: str, address: str, port: int
) -> None:
    _map_trace(fs_win, [f"anynet.any_socket - Logged in from {endpoint} on relay 80e496c0."])
    target_win_users.add_plugin(AnydeskPlugin)

    (record,) = target_win_users.anydesk.logs()

    assert record.event_type == "peer_login"
    assert str(record.remote_ip) == address
    assert record.remote_port == port
    assert record.relay_id == "80e496c0"
    assert record.remote_id is None
    assert record.remote_fingerprint is None


def test_anydesk_trace_no_unsupported_attribution(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    messages = [
        "anynet.relay_conn - External address: 192.0.2.123:50831.",
        "anynet.relay_conn - Client-ID: 442226597 (FPR: 8e28a2a25b30).",
        "main - Quoted anynet.any_socket - Client-ID: 442226597 (FPR: 8e28a2a25b30).",
        "anynet.any_socket - New user data. Client-ID: 442226597 (FPR: 8e28a2a25b30).",
        "anynet.any_socket - Client-ID: unknown (FPR: 8e28a2a25b30).",
        "anynet.any_socket - Client-ID: 442226597 (FPR: not-hex).",
        "anynet.any_socket - Logged in from 999.0.2.21:443 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 192.0.2.21:65536 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 192.0.2.21:-1 on relay 80e496c0.",
        "anynet.any_socket - Logged in from 2001:db8::21:443 on relay 80e496c0.",
    ]
    _map_trace(fs_win, messages)
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert [r.message for r in records] == [f"info lsvc 1234 1337 21 {message}" for message in messages]
    _assert_no_peer_details(records)


def test_anydesk_trace_invalid_destination(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    # Destination 0 failed CID lookup; this is not evidence that a registered peer is offline.
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(NATIVE_ZERO_DESTINATION))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 5
    assert records[1].message.endswith("Retrieval failed (anynet_invalid_cid).")
    assert records[2].message.endswith("Net socket error: anynet_invalid_cid.")
    assert records[3].message == DIALOG_MESSAGE
    assert records[3].ts == datetime(2026, 12, 8, 18, 24, 6, 46000, tzinfo=timezone.utc)
    assert records[4].message == "info front 5812 5912 app.frontend_session - Session stopped."
    _assert_no_peer_details(records)
    assert list(target_win_users.anydesk.connections()) == []


def test_anydesk_trace_registered_offline_destination(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    # Separate captures: the target registered, then another client attempted it after shutdown.
    fs_win.map_file_fh("ProgramData/AnyDesk/registration.trace", BytesIO(NATIVE_OFFLINE_TARGET_REGISTRATION))
    fs_win.map_file_fh("Users/John/AppData/Roaming/AnyDesk/ad.trace", BytesIO(NATIVE_OFFLINE_DESTINATION))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())
    offline = [record for record in records if record.username == "John"]

    assert len(records) == 7
    assert len(offline) == 5
    assert [r.event_type for r in offline] == [None, "peer_identity", None, None, None]
    assert offline[1].remote_id == "1248439820"
    assert offline[1].remote_fingerprint == "4b62cbfd3c79"
    assert offline[2].message.endswith("Client appears to be offline.")
    assert offline[3].message == (
        "info front 3320 3268 gui.display_panel - Showing the disconnect dialog (This desk is not available.\n\n"
        "Please make sure that AnyDesk is running on the remote device and it is connected to the internet.)."
    )
    _assert_no_peer_details([r for r in records if r is not offline[1]])
    assert list(target_win_users.anydesk.connections()) == []


@pytest.mark.parametrize("complete", [False, True])
def test_anydesk_trace_disconnect_dialog_at_eof(
    target_win_users: Target, fs_win: VirtualFilesystem, complete: bool
) -> None:
    data = b"".join(NATIVE_DIALOG_LINES if complete else NATIVE_DIALOG_LINES[:1]).rstrip(b"\r\n")
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    (record,) = target_win_users.anydesk.logs()

    assert record.message == (DIALOG_MESSAGE if complete else DIALOG_MESSAGE.split("\n")[0])


def test_anydesk_trace_malformed_record_boundaries(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    # Date-shaped headers and severity/context headers both delimit damaged timestamps.
    malformed = (
        b"info 2026-12-08 invalid-time front 5812 5772 app.session - Bad time.\r\n"
        b"error not-a-date invalid-time front 5812 5772 app.session - Bad date and time.\r\n"
    )
    data = NATIVE_DIALOG_LINES[1] + NATIVE_DIALOG_LINES[0] + malformed + NATIVE_FOLLOWING_RECORD
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.logs())

    assert [r.message for r in records] == [
        DIALOG_MESSAGE.split("\n")[0],
        "info front 5812 5912 app.frontend_session - Session stopped.",
    ]
    warnings = [record.message for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 3
    assert "Please check for typing errors.)." in warnings[0]
    assert "Bad time." in warnings[1]
    assert "Bad date and time." in warnings[2]


def test_anydesk_trace_continuation_can_start_with_log_level(
    target_win_users: Target, fs_win: VirtualFilesystem
) -> None:
    data = NATIVE_DIALOG_LINES[0] + b"error information without trace context\n" + NATIVE_DIALOG_LINES[1]
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    (record,) = target_win_users.anydesk.logs()

    assert record.message == DIALOG_MESSAGE.replace("\n", "\nerror information without trace context\n")


def test_anydesk_trace_network_timeout(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    fs_unix.map_file_fh("/var/log/anydesk.trace", BytesIO(NATIVE_LINUX_SERVICE_TIMEOUT))
    fs_unix.map_file_fh("/root/.anydesk/anydesk.trace", BytesIO(NATIVE_LINUX_USER_STOPPED))
    target_unix_users.add_plugin(AnydeskPlugin)

    records = list(target_unix_users.anydesk.logs())
    service = [record for record in records if record.source == "/var/log/anydesk.trace"]
    user = [record for record in records if record.source == "/root/.anydesk/anydesk.trace"]

    assert [r.message for r in service] == [
        "info gsvc main 27 27 64 anynet.any_socket - Direct connection closed (errno_110).",
        "info gsvc main 27 27 64 anynet.any_socket - Send connection closed (direct).",
        "error gsvc main 27 27 63 app.session - Net socket closed: errno_110.",
    ]
    assert [r.message for r in user] == [
        "info front ctrl 965 980 app.local_file_transfer - File transfer stopped.",
        "info front ctrl 965 980 app.frontend_session - Session stopped.",
    ]
    assert all(r.ts == datetime(2026, 12, 8, 19, 6, 6, 525000, tzinfo=timezone.utc) for r in service)
    assert all(r.username is None for r in service)
    assert all(r.username == "root" for r in user)
    _assert_no_peer_details(records)


def test_anydesk_trace_network_recovery_closure(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    # This wording occurred after network recovery without any UI Cancel/Disconnect action.
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(NATIVE_WINDOWS_RECOVERY_CLOSURE))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 7
    assert records[2].message == "error lsvc 5244 5252 31 app.session - Net socket closed: result_closed."
    assert records[4].message == "info back 1864 2520 app.backend_session - The user has requested a connection quit."
    assert records[-1].message == "info lctrl 5248 3764 app.local_file_transfer - File transfer stopped."
    assert records[2].ts == datetime(2026, 12, 8, 19, 11, 0, 722000, tzinfo=timezone.utc)
    _assert_no_peer_details(records)
    assert list(target_win_users.anydesk.filetransfer()) == []


def test_anydesk_remoteaccess_namespace(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    fs_unix.map_file_fh(
        "/etc/anydesk/connection_trace.txt", BytesIO(b"Incoming 2025-01-01, 13:37 User remote@ad 123456789\n")
    )
    fs_unix.map_file_fh("/etc/anydesk/chat/123456789.txt", BytesIO(b"------ 2025-01-01, 13:37 ------\nMe: Hello\n"))
    fs_unix.map_file_fh(
        "/var/log/anydesk.trace",
        BytesIO(
            b"info 2025-01-01 13:37:29.425 lsvc 1234 1337 "
            b"anynet.any_socket - Logged in from 192.0.2.21:443 on relay 80e496c0.\n"
        ),
    )

    assert len(list(target_unix_users.anydesk())) == 3
    (connection,) = target_unix_users.remoteaccess.connections()
    (chat,) = target_unix_users.remoteaccess.chat()
    (log,) = target_unix_users.remoteaccess.logs()
    assert connection.remote_id == chat.remote_id == "123456789"
    assert str(log.remote_ip) == "192.0.2.21"
