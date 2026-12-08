from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native Windows Sandbox AnyDesk 9.8.5 captures on 2026-12-08. CLI destination 000000000 became address 0;
# UI-entered destinations 4294967295 and 2000000000 also produced "Invalid Destination Address".
# These prove invalid CID lookup failures, not unregistered or offline peers.
# The selected complete records retain their exact bytes (UTF-8, no BOM); omitted records are unrelated context.
# Trace records end in CRLF; the disconnect dialog contains an embedded LF followed by a headerless continuation.
# Source lab/unknown-id/after-zero/ad.trace, physical lines 331, 348, 350, 355-357:
# SHA-256 eb49f5935a6804bc04420becae00816cd9fed7f1929126daf2003c0ccbeaf9e6.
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
# Source lab/unknown-id/after-final-probe/ad.trace, physical lines 405, 414, 416, 421-423 and 446, 455, 457, 462-464:
# SHA-256 641b4f5dffd515f7c0ccb862a05c104c443a6eaaedd7ec7f97948576b19590f9.
NATIVE_LARGE_DESTINATION = (
    b"   info 2026-12-08 18:26:48.546       lsvc   6108   3732   40                      app.session - "
    b'1: Connecting to "4294967295"\r\n'
    b"   info 2026-12-08 18:26:48.640       lsvc   6108   3732   41                anynet.any_socket - "
    b"Retrieval failed (anynet_invalid_cid).\r\n"
    b"  error 2026-12-08 18:26:48.640       lsvc   6108   3732   40                      app.session - "
    b"Net socket error: anynet_invalid_cid.\r\n"
    b"   info 2026-12-08 18:26:48.640      front   5812   5772                     gui.display_panel - "
    b"Showing the disconnect dialog (The address you have entered is invalid.\n"
    b"Please check for typing errors.).\r\n"
    b"   info 2026-12-08 18:26:48.687      front   5812   5912                  app.frontend_session - "
    b"Session stopped.\r\n"
)
NATIVE_NUMERIC_DESTINATION = (
    b"   info 2026-12-08 18:27:28.280       lsvc   6108   3732   42                      app.session - "
    b'1: Connecting to "2000000000"\r\n'
    b"   info 2026-12-08 18:27:28.359       lsvc   6108   3732   43                anynet.any_socket - "
    b"Retrieval failed (anynet_invalid_cid).\r\n"
    b"  error 2026-12-08 18:27:28.359       lsvc   6108   3732   42                      app.session - "
    b"Net socket error: anynet_invalid_cid.\r\n"
    b"   info 2026-12-08 18:27:28.359      front   5812   5772                     gui.display_panel - "
    b"Showing the disconnect dialog (The address you have entered is invalid.\n"
    b"Please check for typing errors.).\r\n"
    b"   info 2026-12-08 18:27:28.406      front   5812   5912                  app.frontend_session - "
    b"Session stopped.\r\n"
)
NATIVE_DIALOG_LINES = NATIVE_ZERO_DESTINATION.splitlines(keepends=True)[-3:-1]
NATIVE_FOLLOWING_RECORD = NATIVE_ZERO_DESTINATION.splitlines(keepends=True)[-1]
DIALOG_MESSAGE = (
    "info front 5812 5772 gui.display_panel - Showing the disconnect dialog "
    "(The address you have entered is invalid.\nPlease check for typing errors.)."
)
PEER_FIELDS = ("event_type", "remote_id", "remote_ip", "remote_port", "relay_id", "remote_fingerprint")


@pytest.mark.parametrize(
    ("data", "destination", "times", "digest"),
    [
        (
            NATIVE_ZERO_DESTINATION,
            "0",
            ("18:24:05.937", "18:24:06.030", "18:24:06.046", "18:24:06.062"),
            "18464ed7126fd4cb955be53310f4c0612b839265e904ead7168d81abae93058e",
        ),
        (
            NATIVE_LARGE_DESTINATION,
            "4294967295",
            ("18:26:48.546", "18:26:48.640", "18:26:48.640", "18:26:48.687"),
            "9fc9b464e379b4c1fb0144880727885eddc6784d3fba9e9df8a0f9847c3f01c6",
        ),
        (
            NATIVE_NUMERIC_DESTINATION,
            "2000000000",
            ("18:27:28.280", "18:27:28.359", "18:27:28.359", "18:27:28.406"),
            "625898c888694239bf481742e54ba46b88f8855c415989a34647d63c5322da01",
        ),
    ],
    ids=["zero", "large-numeric", "numeric"],
)
def test_anydesk_native_invalid_destination(
    target_win_users: Target,
    fs_win: VirtualFilesystem,
    caplog: pytest.LogCaptureFixture,
    data: bytes,
    destination: str,
    times: tuple[str, str, str, str],
    digest: str,
) -> None:
    assert hashlib.sha256(data).hexdigest() == digest
    path = "Users/John/AppData/Roaming/AnyDesk/ad.trace"
    fs_win.map_file_fh(path, BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.logs())

    assert len(records) == 5
    attempt_ts, failure_ts, dialog_ts, stopped_ts = [
        datetime.fromisoformat(f"2026-12-08T{value}+00:00") for value in times
    ]
    assert [record.ts for record in records] == [attempt_ts, failure_ts, failure_ts, dialog_ts, stopped_ts]
    assert records[0].message.endswith(f'app.session - 1: Connecting to "{destination}"')
    assert records[1].message.endswith("anynet.any_socket - Retrieval failed (anynet_invalid_cid).")
    assert records[2].message.endswith("app.session - Net socket error: anynet_invalid_cid.")
    assert records[-2].message == DIALOG_MESSAGE
    assert records[-1].message == "info front 5812 5912 app.frontend_session - Session stopped."
    assert all(record.source == f"C:/{path}" for record in records)
    user = target_win_users.user_details.find(username="John").user
    assert all(record.username == user.name and record.user_id == user.sid for record in records)
    assert all(record.user_home == user.home for record in records)
    assert all(getattr(record, field) is None for record in records for field in PEER_FIELDS)
    assert list(target_win_users.anydesk.connections()) == []
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]


@pytest.mark.parametrize("complete", [False, True])
def test_anydesk_native_disconnect_dialog_at_eof(
    target_win_users: Target, fs_win: VirtualFilesystem, complete: bool
) -> None:
    # Native bytes with synthetic truncation: either the first physical line or the complete dialog at EOF.
    data = b"".join(NATIVE_DIALOG_LINES if complete else NATIVE_DIALOG_LINES[:1]).rstrip(b"\r\n")
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 1
    assert records[0].message == (DIALOG_MESSAGE if complete else DIALOG_MESSAGE.split("\n")[0])
    assert records[0].ts == datetime(2026, 12, 8, 18, 24, 6, 46000, tzinfo=timezone.utc)
    assert all(getattr(records[0], field) is None for field in PEER_FIELDS)


@pytest.mark.parametrize(
    "prefix",
    [b"info 2026-12-08 invalid-time", b"error not-a-date 18:24:06.050", b"error not-a-date invalid-time"],
)
def test_anydesk_disconnect_dialog_preserves_malformed_record_boundaries(
    target_win_users: Target, fs_win: VirtualFilesystem, caplog: pytest.LogCaptureFixture, prefix: bytes
) -> None:
    # Synthetic arrangement of native lines. The orphan remains a warning, and a malformed timestamp
    # starts a separate record instead of being assigned to the incomplete dialog's timestamp.
    malformed = prefix + b" front 5812 5772 app.session - Separate malformed record.\r\n"
    data = NATIVE_DIALOG_LINES[1] + NATIVE_DIALOG_LINES[0] + malformed + NATIVE_FOLLOWING_RECORD
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)
    caplog.clear()

    with caplog.at_level(logging.WARNING):
        records = list(target_win_users.anydesk.logs())

    assert len(records) == 2
    assert records[0].message == DIALOG_MESSAGE.split("\n")[0]
    assert records[1].message == "info front 5812 5912 app.frontend_session - Session stopped."
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert "Please check for typing errors.)." in warnings[0].message
    assert "Separate malformed record." in warnings[1].message


def test_anydesk_disconnect_dialog_continuation_can_start_with_log_level(
    target_win_users: Target, fs_win: VirtualFilesystem
) -> None:
    # A severity word alone is not a trace header. Synthetic continuation text tests that boundary.
    data = NATIVE_DIALOG_LINES[0] + b"error information without trace context\n" + NATIVE_DIALOG_LINES[1]
    fs_win.map_file_fh("ProgramData/AnyDesk/ad.trace", BytesIO(data))
    target_win_users.add_plugin(AnydeskPlugin)

    records = list(target_win_users.anydesk.logs())

    assert len(records) == 1
    assert records[0].message == DIALOG_MESSAGE.replace("\n", "\nerror information without trace context\n")
