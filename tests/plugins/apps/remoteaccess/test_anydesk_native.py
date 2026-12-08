from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


# Native logs captured on 2026-12-08 from an isolated Windows Sandbox running
# portable AnyDesk 9.8.5, build 20261202152917, with a controlled Linux 8.1.1 peer.
# The guest used W. Europe Standard Time; recorded action times confirmed UTC.
# These strings reproduce the captured bytes exactly: UTF-16LE, no BOM, CRLF.
# First request: send "hi" before rejecting at 17:03 UTC. Second request:
# accept at 17:05, send "ok" at 17:05, receive "ja" at 17:06, then disconnect.
# The last message remains under the 17:05 chat heading, proving block semantics.
# connection_trace.txt SHA-256: 3400d2cce776d67b76b3b3987bc6a3ba3ca4a460107aadc32ea3fc372587c515
# chat/1611609953.txt SHA-256: 0bb33ede5fe734b63eb71e5404d7dc6ad02e0895ce6e1186853027d0ae905e02
NATIVE_CONNECTIONS = (
    "Incoming    2026-12-08, 17:03    REJECTED                         1611609953    1611609953\r\n"
    "Incoming    2026-12-08, 17:05    User                             1611609953    1611609953\r\n"
).encode("utf-16-le")
NATIVE_CHAT = (
    "\r\n------ 2026-12-08, 17:03 ------\r\nMe: hi\r\n\r\n------ 2026-12-08, 17:05 ------\r\nMe: ok\r\n-: ja\r\n"
).encode("utf-16-le")

# Native custom-path artifacts from the later Windows 9.8.5 capture on the same day.
# user.conf is a UTF-8 export filtered to these two exact configuration lines; native escaping is retained.
# Chat bytes are unchanged UTF-16LE without BOM. Both artifacts use CRLF.
# Sources: lab/extended/windows-output/{user/user.conf,custom-chat/764203166.txt}.
NATIVE_CUSTOM_CONFIG = b"ad.privacy.chat.path=C:\\\\AnyDeskLab\\\\CustomChat\r\nad.privacy.chat.path_cfg=2\r\n"
NATIVE_CUSTOM_CHAT = "\r\n------ 2026-12-08, 17:28 ------\r\n-: custom-path café 日本語\r\n".encode("utf-16-le")


def test_anydesk_native_windows_requests_and_chat(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    directory = "Users/John/AppData/Roaming/AnyDesk"
    fs_win.map_file_fh(f"{directory}/connection_trace.txt", BytesIO(NATIVE_CONNECTIONS))
    fs_win.map_file_fh(f"{directory}/chat/1611609953.txt", BytesIO(NATIVE_CHAT))
    target_win_users.add_plugin(AnydeskPlugin)

    connections = list(target_win_users.anydesk.connections())
    chat = list(target_win_users.anydesk.chat())

    assert len(connections) == 2
    assert [record.ts for record in connections] == [
        datetime(2026, 12, 8, 17, 3, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 5, tzinfo=timezone.utc),
    ]
    assert [record.authorization for record in connections] == ["REJECTED", "User"]
    assert all(record.direction == "Incoming" for record in connections)
    assert all(record.remote_alias == record.remote_id == "1611609953" for record in connections)
    assert [record.message for record in connections] == NATIVE_CONNECTIONS.decode("utf-16-le").splitlines()

    assert len(chat) == 2
    assert [record.block_ts for record in chat] == [
        datetime(2026, 12, 8, 17, 3, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 17, 5, tzinfo=timezone.utc),
    ]
    assert [record.message for record in chat] == ["Me: hi", "Me: ok\n-: ja"]
    assert all(record.remote_id == "1611609953" for record in chat)
    assert all(not hasattr(record, "ts") for record in chat)
    assert all(record.username == "John" for record in [*connections, *chat])
    assert all(record.source == f"C:/{directory}/connection_trace.txt" for record in connections)
    assert all(record.source == f"C:/{directory}/chat/1611609953.txt" for record in chat)


def test_anydesk_native_windows_custom_chat(target_win_users: Target, fs_win: VirtualFilesystem) -> None:
    assert hashlib.sha256(NATIVE_CUSTOM_CONFIG).hexdigest() == (
        "53500c7014e4ed8f82f30e936df93984fea54b553a8529f025e8e092f95695b0"
    )
    assert hashlib.sha256(NATIVE_CUSTOM_CHAT).hexdigest() == (
        "9dac53927968a57975180139896dd247277a2978e6c4c21648a114f1669bb49e"
    )
    fs_win.map_file_fh("Users/John/AppData/Roaming/AnyDesk/user.conf", BytesIO(NATIVE_CUSTOM_CONFIG))
    fs_win.map_file_fh("AnyDeskLab/CustomChat/764203166.txt", BytesIO(NATIVE_CUSTOM_CHAT))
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
