from __future__ import annotations

import json
from typing import TYPE_CHECKING

from dissect.util.ts import from_unix_ms

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.descriptor_extensions import UserRecordDescriptorExtension
from dissect.target.helpers.logging import get_logger
from dissect.target.helpers.record import create_extended_descriptor
from dissect.target.plugin import Plugin, export

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.target.helpers.fsutil import TargetPath
    from dissect.target.helpers.record import UnixUserRecord, WindowsUserRecord
    from dissect.target.target import Target

    UserRecord = UnixUserRecord | WindowsUserRecord

log = get_logger(__name__)

ClaudeCodeHistoryRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
    "application/claudecode/history",
    [
        ("datetime", "ts"),
        ("string", "prompt"),
        ("string", "project"),
        ("string", "session_id"),
        ("path", "source"),
    ],
)

ClaudeCodeMCPServerRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
    "application/claudecode/mcp_server",
    [
        ("string", "name"),
        ("string", "scope"),
        ("string", "project"),
        ("string", "transport"),
        ("string", "command"),
        ("string[]", "args"),
        ("string", "url"),
        ("string[]", "env_keys"),
        ("string[]", "header_keys"),
        ("path", "source"),
    ],
)

ClaudeCodePermissionRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
    "application/claudecode/permission",
    [
        ("string", "scope"),
        ("string", "action"),
        ("string", "rule"),
        ("path", "source"),
    ],
)


def _load_json_dict(path: TargetPath) -> dict | None:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        log.warning("Failed to parse JSON file %s: %s", path, exc)
        return None
    if not isinstance(data, dict):
        return None
    return data


def _infer_transport(cfg: dict) -> str:
    explicit = cfg.get("type")
    if isinstance(explicit, str) and explicit:
        return explicit
    if "command" in cfg:
        return "stdio"
    if "url" in cfg:
        return "http"
    return ""


def _iter_mcp_records(
    servers: object,
    *,
    scope: str,
    project: str,
    source: TargetPath,
    user: UserRecord,
    target: Target,
) -> Iterator[ClaudeCodeMCPServerRecord]:
    if not isinstance(servers, dict):
        return

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        raw_args = cfg.get("args")
        args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []

        raw_env = cfg.get("env")
        env_keys = sorted(str(k) for k in raw_env) if isinstance(raw_env, dict) else []

        raw_headers = cfg.get("headers")
        header_keys = sorted(str(k) for k in raw_headers) if isinstance(raw_headers, dict) else []

        command = cfg.get("command")
        url = cfg.get("url")

        yield ClaudeCodeMCPServerRecord(
            name=str(name),
            scope=scope,
            project=project,
            transport=_infer_transport(cfg),
            command=str(command) if isinstance(command, str) else "",
            args=args,
            url=str(url) if isinstance(url, str) else "",
            env_keys=env_keys,
            header_keys=header_keys,
            source=source,
            _user=user,
            _target=target,
        )


class ClaudeCodePlugin(Plugin):
    """Claude Code CLI forensic artifacts plugin."""

    HISTORY_PATH = ".claude/history.jsonl"
    CONFIG_PATH = ".claude.json"
    SETTINGS_PATHS = (
        ("user", ".claude/settings.json"),
        ("user_local", ".claude/settings.local.json"),
    )

    def __init__(self, target: Target):
        super().__init__(target)

        self._history_files: list[tuple[UserRecord, TargetPath]] = []
        self._config_files: list[tuple[UserRecord, TargetPath]] = []
        self._settings_files: list[tuple[UserRecord, str, TargetPath]] = []

        for user_details in target.user_details.all_with_home():
            home = user_details.home_path

            history_path = home.joinpath(self.HISTORY_PATH)
            if history_path.is_file():
                self._history_files.append((user_details.user, history_path))

            config_path = home.joinpath(self.CONFIG_PATH)
            if config_path.is_file():
                self._config_files.append((user_details.user, config_path))

            for scope, rel_path in self.SETTINGS_PATHS:
                settings_path = home.joinpath(rel_path)
                if settings_path.is_file():
                    self._settings_files.append((user_details.user, scope, settings_path))

    def check_compatible(self) -> None:
        if not (self._history_files or self._config_files or self._settings_files):
            raise UnsupportedPluginError("No Claude Code artifacts found")

    @export(record=ClaudeCodeHistoryRecord)
    def claudecode_history(self) -> Iterator[ClaudeCodeHistoryRecord]:
        """Return prompt history entries from Claude Code ``~/.claude/history.jsonl``.

        References:
            - https://code.claude.com/docs/en/settings
        """
        for user, path in self._history_files:
            try:
                fh = path.open("r", encoding="utf-8")
            except OSError as exc:
                log.warning("Failed to open Claude Code history %s: %s", path, exc)
                continue

            with fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError as exc:
                        log.warning("Invalid JSON at %s:%d: %s", path, line_no, exc)
                        continue
                    if not isinstance(entry, dict):
                        continue

                    raw_ts = entry.get("timestamp")
                    ts = None
                    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
                        try:
                            ts = from_unix_ms(raw_ts)
                        except (OverflowError, OSError, ValueError):
                            ts = None

                    display = entry.get("display")
                    project = entry.get("project")
                    session_id = entry.get("sessionId")

                    yield ClaudeCodeHistoryRecord(
                        ts=ts,
                        prompt=str(display) if isinstance(display, str) else "",
                        project=str(project) if isinstance(project, str) else "",
                        session_id=str(session_id) if isinstance(session_id, str) else "",
                        source=path,
                        _user=user,
                        _target=self.target,
                    )

    @export(record=ClaudeCodeMCPServerRecord)
    def claudecode_mcp_servers(self) -> Iterator[ClaudeCodeMCPServerRecord]:
        """Return MCP server definitions from Claude Code ``~/.claude.json``.

        Only ``env`` and ``headers`` key names are emitted; values are intentionally
        omitted so embedded API keys and tokens are not leaked into output records.
        """
        for user, path in self._config_files:
            data = _load_json_dict(path)
            if data is None:
                continue

            yield from _iter_mcp_records(
                data.get("mcpServers"),
                scope="user",
                project="",
                source=path,
                user=user,
                target=self.target,
            )

            projects = data.get("projects")
            if not isinstance(projects, dict):
                continue

            for project_path, project_cfg in projects.items():
                if not isinstance(project_cfg, dict):
                    continue
                yield from _iter_mcp_records(
                    project_cfg.get("mcpServers"),
                    scope="project",
                    project=str(project_path),
                    source=path,
                    user=user,
                    target=self.target,
                )

    @export(record=ClaudeCodePermissionRecord)
    def claudecode_permissions(self) -> Iterator[ClaudeCodePermissionRecord]:
        """Return persisted permission rules from Claude Code ``settings.json`` and ``settings.local.json``."""
        for user, scope, path in self._settings_files:
            data = _load_json_dict(path)
            if data is None:
                continue

            permissions = data.get("permissions")
            if not isinstance(permissions, dict):
                continue

            for action in ("allow", "deny", "ask"):
                rules = permissions.get(action)
                if not isinstance(rules, list):
                    continue
                for rule in rules:
                    if not isinstance(rule, str):
                        continue
                    yield ClaudeCodePermissionRecord(
                        scope=scope,
                        action=action,
                        rule=rule,
                        source=path,
                        _user=user,
                        _target=self.target,
                    )
