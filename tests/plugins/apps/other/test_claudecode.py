from __future__ import annotations

import json
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.plugins.apps.other.claudecode import ClaudeCodePlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target

HISTORY_JSONL = (
    '{"display":"inspect auth middleware","pastedContents":{},"timestamp":1765800000123,'
    '"project":"/srv/webapp","sessionId":"11111111-2222-3333-4444-555555555555"}\n'
    "not valid json\n"
    '{"display":"run unit tests","timestamp":1765800060000,"project":"/srv/webapp"}\n'
).encode()

CLAUDE_JSON = json.dumps(
    {
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/docs"],
                "env": {
                    "API_TOKEN": "SUPER_SECRET_SHOULD_NOT_APPEAR",
                    "LOG_LEVEL": "info",
                },
            },
            "remote-api": {
                "type": "http",
                "url": "https://mcp.example.test/v1",
                "headers": {
                    "Authorization": "Bearer TOP_SECRET_BEARER",
                    "X-Tenant": "acme",
                },
            },
        },
        "projects": {
            "/srv/webapp": {
                "mcpServers": {
                    "db-ro": {
                        "type": "stdio",
                        "command": "uvx",
                        "args": ["mcp-postgres-ro"],
                    }
                }
            }
        },
    }
).encode()

SETTINGS_JSON = json.dumps(
    {
        "permissions": {
            "allow": ["Read(src/**)"],
            "deny": ["Bash(rm -rf *)"],
        }
    }
).encode()

SETTINGS_LOCAL_JSON = json.dumps(
    {
        "permissions": {
            "allow": ["Bash(git status)", "Bash(pytest -q)"],
            "ask": ["Bash(git push *)"],
        }
    }
).encode()


def test_claudecode_incompatible_when_absent(target_unix_users: Target) -> None:
    plugin = ClaudeCodePlugin(target_unix_users)
    with pytest.raises(UnsupportedPluginError):
        plugin.check_compatible()


@pytest.mark.parametrize(
    ("target_name", "fs_name", "home_prefix", "expected_prefix"),
    [
        ("target_win_users", "fs_win", "users\\John", "C:\\Users\\John"),
        ("target_unix_users", "fs_unix", "/home/user", "/home/user"),
    ],
)
def test_claudecode_history(
    target_name: str,
    fs_name: str,
    home_prefix: str,
    expected_prefix: str,
    request: pytest.FixtureRequest,
) -> None:
    fs: VirtualFilesystem = request.getfixturevalue(fs_name)
    target: Target = request.getfixturevalue(target_name)
    sep = "\\" if fs_name == "fs_win" else "/"

    fs.map_file_fh(f"{home_prefix}{sep}.claude{sep}history.jsonl", BytesIO(HISTORY_JSONL))
    target.add_plugin(ClaudeCodePlugin)

    records = list(target.claudecode_history())
    assert len(records) == 2

    assert records[0].ts == datetime(2025, 12, 15, 12, 0, 0, 123000, tzinfo=timezone.utc)
    assert records[0].prompt == "inspect auth middleware"
    assert records[0].project == "/srv/webapp"
    assert records[0].session_id == "11111111-2222-3333-4444-555555555555"
    assert str(records[0].source) == f"{expected_prefix}{sep}.claude{sep}history.jsonl"

    assert records[1].prompt == "run unit tests"
    assert records[1].session_id == ""


def test_claudecode_mcp_servers_redacts_values(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    fs_unix.map_file_fh("/home/user/.claude.json", BytesIO(CLAUDE_JSON))
    target_unix_users.add_plugin(ClaudeCodePlugin)

    records = list(target_unix_users.claudecode_mcp_servers())
    assert len(records) == 3

    by_name = {rec.name: rec for rec in records}

    fs_rec = by_name["filesystem"]
    assert fs_rec.scope == "user"
    assert fs_rec.project == ""
    assert fs_rec.transport == "stdio"
    assert fs_rec.command == "npx"
    assert fs_rec.args == ["-y", "@modelcontextprotocol/server-filesystem", "/srv/docs"]
    assert fs_rec.env_keys == ["API_TOKEN", "LOG_LEVEL"]
    assert fs_rec.header_keys == []

    api_rec = by_name["remote-api"]
    assert api_rec.scope == "user"
    assert api_rec.transport == "http"
    assert api_rec.url == "https://mcp.example.test/v1"
    assert api_rec.header_keys == ["Authorization", "X-Tenant"]

    db_rec = by_name["db-ro"]
    assert db_rec.scope == "project"
    assert db_rec.project == "/srv/webapp"
    assert db_rec.transport == "stdio"
    assert db_rec.command == "uvx"

    rendered = repr(records)
    assert "SUPER_SECRET_SHOULD_NOT_APPEAR" not in rendered
    assert "TOP_SECRET_BEARER" not in rendered


def test_claudecode_permissions(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    fs_unix.map_file_fh("/home/user/.claude/settings.json", BytesIO(SETTINGS_JSON))
    fs_unix.map_file_fh("/home/user/.claude/settings.local.json", BytesIO(SETTINGS_LOCAL_JSON))
    target_unix_users.add_plugin(ClaudeCodePlugin)

    records = list(target_unix_users.claudecode_permissions())
    assert [(r.scope, r.action, r.rule) for r in records] == [
        ("user", "allow", "Read(src/**)"),
        ("user", "deny", "Bash(rm -rf *)"),
        ("user_local", "allow", "Bash(git status)"),
        ("user_local", "allow", "Bash(pytest -q)"),
        ("user_local", "ask", "Bash(git push *)"),
    ]


def test_claudecode_handles_malformed_inputs(target_unix_users: Target, fs_unix: VirtualFilesystem) -> None:
    fs_unix.map_file_fh("/home/user/.claude.json", BytesIO(b"{broken json"))
    fs_unix.map_file_fh("/home/user/.claude/settings.json", BytesIO(b'["not a dict"]'))
    fs_unix.map_file_fh(
        "/home/user/.claude/settings.local.json",
        BytesIO(b'{"permissions":{"allow":[123,"Read(*)"]}}'),
    )
    target_unix_users.add_plugin(ClaudeCodePlugin)

    assert list(target_unix_users.claudecode_mcp_servers()) == []
    assert [(r.scope, r.action, r.rule) for r in target_unix_users.claudecode_permissions()] == [
        ("user_local", "allow", "Read(*)"),
    ]
