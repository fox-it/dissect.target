from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    import pytest

    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native Linux AnyDesk 8.1.1 upload to Windows AnyDesk 9.8.5 on 2026-12-08.
# Network access was dropped at 19:05:36.252 UTC during transfer; this snapshot follows the automatic timeout.
# No UI cancel was used. The transfer log contains only its original start row, without a cancel/finish/failure row.
# A start row alone does not establish why a transfer ended; the separate trace records retain the timeout evidence.
# Source lab/network-drop/linux-snapshots/after-automatic-timeout/etc/anydesk/file_transfer_trace.txt.
# Native encoding is UTF-8 without BOM, with LF line endings.
NATIVE_LINUX_TRANSFER = (
    b"File Manager\t2026-12-08, 19:04\tstart \tupload  \t"
    b"'lab-random-256MiB-network-drop.bin' (~0 B out of 256.00 MiB)\n"
)
# Exact service records from the same snapshot's var/log/anydesk.trace, physical lines 637-639.
# Full capture SHA-256: ce013022be6c19e8ee531f84b0d910e51df643fc97329d1c0795a1e3ac242160.
NATIVE_LINUX_SERVICE_TIMEOUT = (
    b"   info 2026-12-08 19:06:06.525       gsvc   main     27     27   64                anynet.any_socket - "
    b"Direct connection closed (errno_110).\n"
    b"   info 2026-12-08 19:06:06.525       gsvc   main     27     27   64                anynet.any_socket - "
    b"Send connection closed (direct).\n"
    b"  error 2026-12-08 19:06:06.525       gsvc   main     27     27   63                      app.session - "
    b"Net socket closed: errno_110.\n"
)
# Exact user records from the same snapshot's home/labuser/.anydesk/anydesk.trace, physical lines 238 and 242.
# Full capture SHA-256: d826b16a99184e1333fbccfb0f0a68c583f896cfe93f92cfe08e0fb1ea953336.
NATIVE_LINUX_USER_STOPPED = (
    b"   info 2026-12-08 19:06:06.533      front   ctrl    965    980               app.local_file_transfer - "
    b"File transfer stopped.\n"
    b"   info 2026-12-08 19:06:06.533      front   ctrl    965    980                  app.frontend_session - "
    b"Session stopped.\n"
)
# Windows' primary outage snapshot was frozen at 19:10:43.228 UTC, over five minutes after the drop.
# No disconnect was logged yet. Its UTF-16LE/no-BOM/LF transfer log is byte-identical in both snapshots:
# lab/network-drop/windows-snapshots/{after-five-minute-outage,after-network-recovery}/user/file_transfer_trace.txt.
NATIVE_WINDOWS_TRANSFER = (
    "File Manager\t2026-12-08, 19:04\tstart \tdownload\t'lab-random-256MiB-network-drop.bin' (~0 B out of 256.00 MiB)\n"
).encode("utf-16-le")
# The separate recovery phase restored network access at 19:10:54.058-.186 UTC; native closure followed at 19:11:00.
# No UI Cancel, Retry or Disconnect was clicked. The "user has requested" line nevertheless appeared automatically;
# preserve its wording without deriving a manual cancellation event or actor from it.
# Exact selected UTF-8/CRLF records from lab/network-drop/windows-snapshots/after-network-recovery/user/ad.trace:
# physical lines 552-554, 557-558, 562 and 576; full SHA-256 below.
# ab15412ad3f119336023c438b825725540ddc65c64a68d2e8047ac41d8e0446b.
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


def test_anydesk_native_network_drop_linux_has_only_start(
    target_unix_users: Target, fs_unix: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    assert hashlib.sha256(NATIVE_LINUX_TRANSFER).hexdigest() == (
        "c9d6fe2048ed4e181199c1b87a1f5c0101a90d07cff9e28b7c8ebd96cf2f4c4f"
    )
    path = "/etc/anydesk/file_transfer_trace.txt"
    fs_unix.map_file_fh(path, BytesIO(NATIVE_LINUX_TRANSFER))
    target_unix_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_unix_users.anydesk.filetransfer())

    assert len(records) == 1
    record = records[0]
    assert record.ts == datetime(2026, 12, 8, 19, 4, tzinfo=timezone.utc)
    assert record.method == "File Manager"
    assert record.status == "start"
    assert record.direction == "upload"
    assert record.filename == "lab-random-256MiB-network-drop.bin"
    assert record.transferred_size == "~0 B"
    assert record.total_size == "256.00 MiB"
    assert record.message == NATIVE_LINUX_TRANSFER.decode("utf-8").rstrip("\n").replace("\t", " ")
    assert record.source == path
    assert record.username is None
    assert record.user_id is None
    assert record.user_home is None
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]


def test_anydesk_native_network_drop_linux_timeout_traces(
    target_unix_users: Target, fs_unix: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    assert hashlib.sha256(NATIVE_LINUX_SERVICE_TIMEOUT).hexdigest() == (
        "9f807a08766c74cacff970050b9b2beb952ac93046e765892f7939b8b536ca25"
    )
    assert hashlib.sha256(NATIVE_LINUX_USER_STOPPED).hexdigest() == (
        "6d8da4930f10c1185ead00e9fe3374d615a32ec008df9375b20893d71e538633"
    )
    service_path = "/var/log/anydesk.trace"
    # Map the native home-directory trace into the fixture's known root user.
    user_path = "/root/.anydesk/anydesk.trace"
    fs_unix.map_file_fh(service_path, BytesIO(NATIVE_LINUX_SERVICE_TIMEOUT))
    fs_unix.map_file_fh(user_path, BytesIO(NATIVE_LINUX_USER_STOPPED))
    target_unix_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_unix_users.anydesk.logs())

    assert len(records) == 5
    service_records = [record for record in records if record.source == service_path]
    user_records = [record for record in records if record.source == user_path]
    assert [record.message for record in service_records] == [
        "info gsvc main 27 27 64 anynet.any_socket - Direct connection closed (errno_110).",
        "info gsvc main 27 27 64 anynet.any_socket - Send connection closed (direct).",
        "error gsvc main 27 27 63 app.session - Net socket closed: errno_110.",
    ]
    assert [record.message for record in user_records] == [
        "info front ctrl 965 980 app.local_file_transfer - File transfer stopped.",
        "info front ctrl 965 980 app.frontend_session - Session stopped.",
    ]
    assert all(record.ts == datetime(2026, 12, 8, 19, 6, 6, 525000, tzinfo=timezone.utc) for record in service_records)
    assert all(record.ts == datetime(2026, 12, 8, 19, 6, 6, 533000, tzinfo=timezone.utc) for record in user_records)
    assert all(record.username is None and record.user_id is None for record in service_records)
    assert all(record.username == "root" and record.user_id == "0" for record in user_records)
    assert all(record.user_home == "/root" for record in user_records)
    assert all(getattr(record, field) is None for record in records for field in PEER_FIELDS)
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]


def test_anydesk_native_network_drop_windows_has_only_start(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    assert hashlib.sha256(NATIVE_WINDOWS_TRANSFER).hexdigest() == (
        "904fc841e928a51a78bbfd6c6327539721b49516e3ecffee4629d8f595b55c0f"
    )
    path = "Users/John/AppData/Roaming/AnyDesk/file_transfer_trace.txt"
    fs_win.map_file_fh(path, BytesIO(NATIVE_WINDOWS_TRANSFER))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.filetransfer())

    assert len(records) == 1
    record = records[0]
    assert record.ts == datetime(2026, 12, 8, 19, 4, tzinfo=timezone.utc)
    assert record.method == "File Manager"
    assert record.status == "start"
    assert record.direction == "download"
    assert record.filename == "lab-random-256MiB-network-drop.bin"
    assert record.transferred_size == "~0 B"
    assert record.total_size == "256.00 MiB"
    assert record.message == NATIVE_WINDOWS_TRANSFER.decode("utf-16-le").rstrip("\n").replace("\t", " ")
    assert record.source == f"C:/{path}"
    user = target_win_users.user_details.find(username="John").user
    assert record.username == user.name
    assert record.user_id == user.sid
    assert record.user_home == user.home
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]


def test_anydesk_native_network_recovery_windows_closure(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture
) -> None:
    assert hashlib.sha256(NATIVE_WINDOWS_RECOVERY_CLOSURE).hexdigest() == (
        "02a539712441698e9fc18c3a6fa819118369ae8633cfa35a7c043c6ef835c609"
    )
    path = "Users/John/AppData/Roaming/AnyDesk/ad.trace"
    fs_win.map_file_fh(path, BytesIO(NATIVE_WINDOWS_RECOVERY_CLOSURE))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.logs())

    assert len(records) == 7
    closed_ts = datetime(2026, 12, 8, 19, 11, 0, 722000, tzinfo=timezone.utc)
    assert [record.ts for record in records] == [
        closed_ts,
        closed_ts,
        closed_ts,
        closed_ts,
        closed_ts,
        datetime(2026, 12, 8, 19, 11, 0, 723000, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 19, 11, 0, 724000, tzinfo=timezone.utc),
    ]
    assert [record.message for record in records] == [
        "info lsvc 5244 5252 32 anynet.any_socket - Direct connection closed (result_closed).",
        "info lsvc 5244 5252 32 anynet.any_socket - Send connection closed (direct).",
        "error lsvc 5244 5252 31 app.session - Net socket closed: result_closed.",
        "info back 1864 1880 app.backend_session - The socket was closed remotely.",
        "info back 1864 2520 app.backend_session - The user has requested a connection quit.",
        "info back 1864 1828 app.backend_session - Session stopped.",
        "info lctrl 5248 3764 app.local_file_transfer - File transfer stopped.",
    ]
    assert all(record.source == f"C:/{path}" for record in records)
    user = target_win_users.user_details.find(username="John").user
    assert all(record.username == user.name and record.user_id == user.sid for record in records)
    assert all(record.user_home == user.home for record in records)
    assert all(getattr(record, field) is None for record in records for field in PEER_FIELDS)
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]
