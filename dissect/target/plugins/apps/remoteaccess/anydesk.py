from __future__ import annotations

import re
from datetime import datetime, timezone
from io import TextIOWrapper
from ipaddress import ip_address
from pathlib import PureWindowsPath
from typing import TYPE_CHECKING

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.descriptor_extensions import UserRecordDescriptorExtension
from dissect.target.helpers.record import create_extended_descriptor
from dissect.target.plugin import OperatingSystem, export
from dissect.target.plugins.apps.remoteaccess.remoteaccess import (
    GENERIC_FILE_TRANSFER_RECORD_FIELDS,
    GENERIC_LOG_RECORD_FIELDS,
    RemoteAccessPlugin,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from flow.record import Record

    from dissect.target.helpers.fsutil import TargetPath
    from dissect.target.plugins.general.users import UserDetails
    from dissect.target.target import Target


RE_CONNECTION = re.compile(
    r"^(?P<direction>Incoming|Outgoing)\s+(?P<ts>\d{4}-\d{2}-\d{2},\s+\d{2}:\d{2})\s+"
    r"(?P<authorization>\S+)\s+(?P<remote_alias>\S(?:.*?\S)?)\s+(?P<remote_id>\d+)$"
)
RE_CHAT_HEADER = re.compile(r"^-{3,}\s*(\d{4}-\d{2}-\d{2},\s+\d{2}:\d{2})\s*-{3,}$")
RE_PEER_ID = re.compile(
    r"^Client-ID:\s+(?P<remote_id>\d+)(?:\s+\([^()]*\))?\s+"
    r"\(FPR:\s*(?P<remote_fingerprint>[0-9a-fA-F]+)\)\.?$"
)
RE_PEER_LOGIN = re.compile(r"^Logged in from (?P<endpoint>\S+) on relay (?P<relay_id>\S+?)\.?$")
RE_FILE_TRANSFER_DETAILS = re.compile(
    r"^'(?P<filename>.*)'\s+\((?P<transferred_size>~[^()]+) out of (?P<total_size>[^()]+)\)"
)
RE_TRACE_HEADER = re.compile(
    r"^\s*(?:\S+\s+\d{4}-\d{2}-\d{2}(?:\s|$)|"
    r"(?:trace|debug|info|warning|error|fatal)\s+\S+\s+\S+\s+\S+\s+"
    r"\d+\s+\d+\s+(?:\d+\s+)?\S+ - )"
)


class AnydeskPlugin(RemoteAccessPlugin):
    """Anydesk plugin."""

    __namespace__ = "anydesk"

    # Anydesk logs when installed as a service
    SERVICE_GLOBS = (
        # Standard client >= Windows 7
        "sysvol/ProgramData/AnyDesk/*.trace",
        # Custom client >= Windows 7
        "sysvol/ProgramData/AnyDesk/ad_*/*.trace",
        # Windows XP / 2003
        "sysvol/Documents and Settings/Public/AnyDesk/*.trace",
        "sysvol/Documents and Settings/Public/AnyDesk/ad_*/*.trace",
        # Standard/Custom client Linux/MacOS
        "var/log/anydesk*/*.trace",
        "var/log/anydesk*.trace",
    )

    # Anydesk Filetransfer logs when installed as a service
    FILETRANSFER_SERVICE_LOGS = (
        # File transfer service log
        "sysvol/ProgramData/AnyDesk/file_transfer_trace.txt",
    )

    # User specific Anydesk filetransfer log
    FILETRANSFER_USER_LOGS = (
        # File transfer log
        "AppData/Roaming/AnyDesk/file_transfer_trace.txt",
    )

    # User specific Anydesk logs
    USER_GLOBS = (
        # Standard client Windows
        "AppData/Roaming/AnyDesk/*.trace",
        # Custom client Windows
        "AppData/Roaming/AnyDesk/ad_*/*.trace",
        # Windows XP / 2003
        "AppData/AnyDesk/*.trace",
        # Standard client Linux/MacOS
        ".anydesk/*.trace",
        # Custom client Linux/MacOS
        ".anydesk_ad_*/*.trace",
    )

    # Connection and chat logs live alongside configuration files, rather than Unix service traces.
    SERVICE_DIRS = (
        "sysvol/ProgramData/AnyDesk",
        "sysvol/ProgramData/AnyDesk/ad_*",
        "sysvol/Documents and Settings/Public/AnyDesk",
        "sysvol/Documents and Settings/Public/AnyDesk/ad_*",
        "etc/anydesk",
        "etc/anydesk_ad_*",
    )
    USER_DIRS = (
        "AppData/Roaming/AnyDesk",
        "AppData/Roaming/AnyDesk/ad_*",
        "AppData/AnyDesk",
        ".anydesk",
        # Native AnyDesk Linux 8.1.1 stores chat logs in this nested directory.
        ".anydesk/AnyDesk",
        ".anydesk_ad_*",
        # Capitalization and custom-client spelling documented for Unix chat logs.
        ".AnyDesk",
        ".AnyDesk-ad_*",
    )

    RemoteAccessLogRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
        "application/remoteaccess/anydesk/log",
        [
            *GENERIC_LOG_RECORD_FIELDS,
            ("string", "event_type"),
            ("string", "remote_id"),
            ("net.ipaddress", "remote_ip"),
            ("uint16", "remote_port"),
            ("string", "relay_id"),
            ("string", "remote_fingerprint"),
        ],
    )

    RemoteAccessFileTransferRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
        "application/remoteaccess/anydesk/filetransfer",
        [
            *GENERIC_FILE_TRANSFER_RECORD_FIELDS,
            ("string", "method"),
            ("string", "status"),
            ("string", "direction"),
            ("string", "transferred_size"),
            ("string", "total_size"),
        ],
    )

    ConnectionRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
        "application/remoteaccess/anydesk/connection",
        [
            *GENERIC_LOG_RECORD_FIELDS,
            ("string", "direction"),
            ("string", "authorization"),
            ("string", "remote_alias"),
            ("string", "remote_id"),
        ],
    )

    ChatRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
        "application/remoteaccess/anydesk/chat",
        [
            ("datetime", "block_ts"),
            ("string", "remote_id"),
            ("string", "message"),
            ("path", "source"),
        ],
    )

    def __init__(self, target: Target):
        super().__init__(target)

        self.trace_files: set[tuple[TargetPath, UserDetails | None]] = set()
        self.filetransfer_files: set[tuple[TargetPath, UserDetails | None]] = set()
        self.connection_files: set[tuple[TargetPath, Record | None]] = set()
        self.chat_files: set[tuple[TargetPath, Record | None]] = set()

        # Anydesk trace file service globs
        for trace_glob in self.SERVICE_GLOBS:
            for path in self.target.fs.path().glob(trace_glob):
                self.trace_files.add((path, None))

        # Anydesk filetransfer service globs
        for trace_glob in self.FILETRANSFER_SERVICE_LOGS:
            for path in self.target.fs.path().glob(trace_glob):
                self.filetransfer_files.add((path, None))

        for directory_glob in self.SERVICE_DIRS:
            for directory in self.target.fs.path().glob(directory_glob):
                self._find_artifacts(directory, None)

        for user_details in self.target.user_details.all_with_home():
            # Anydesk trace file user globs
            for trace_glob in self.USER_GLOBS:
                for path in user_details.home_path.glob(trace_glob):
                    self.trace_files.add((path, user_details.user))

            # Anydesk filetransfer User globs
            for trace_glob in self.FILETRANSFER_USER_LOGS:
                for path in user_details.home_path.glob(trace_glob):
                    self.filetransfer_files.add((path, user_details.user))

            for directory_glob in self.USER_DIRS:
                for directory in user_details.home_path.glob(directory_glob):
                    self._find_artifacts(directory, user_details.user)

    def _find_artifacts(self, directory: TargetPath, user: Record | None) -> None:
        if not directory.is_dir():
            return
        connection_file = directory / "connection_trace.txt"
        if connection_file.is_file():
            self.connection_files.add((connection_file, user))
        filetransfer_file = directory / "file_transfer_trace.txt"
        if filetransfer_file.is_file():
            self.filetransfer_files.add((filetransfer_file, user))
        for chat_file in directory.glob("chat/*.txt"):
            if chat_file.is_file():
                self.chat_files.add((chat_file, user))
        self._find_configured_chat(directory, user)

    def _find_configured_chat(self, directory: TargetPath, user: Record | None) -> None:
        config = directory / "user.conf"
        if not config.is_file():
            return
        for line in read_text_lines(config):
            key, separator, value = line.strip().partition("=")
            if not separator or key.strip() != "ad.privacy.chat.path":
                continue
            # Native AnyDesk config escapes backslashes. Decode only that escape, preserving Unicode paths.
            value = value.strip().replace("\\\\", "\\")
            if self.target.os == OperatingSystem.WINDOWS:
                is_absolute = PureWindowsPath(value).is_absolute()
            else:
                is_absolute = value.startswith("/")
            if not is_absolute:
                continue
            # A stored path may still contain historical logs when path_cfg no longer selects custom logging.
            # Resolve only in the target filesystem, including mapped UNC paths; never access the host or network.
            chat_directory = self.target.fs.path(value)
            if chat_directory.is_dir():
                for chat_file in chat_directory.glob("*.txt"):
                    if chat_file.is_file():
                        self.chat_files.add((chat_file, user))

    def check_compatible(self) -> None:
        if not any((self.trace_files, self.filetransfer_files, self.connection_files, self.chat_files)):
            raise UnsupportedPluginError("No Anydesk files found on target")

    @export(record=RemoteAccessLogRecord)
    def logs(self) -> Iterator[RemoteAccessLogRecord]:
        """Parse AnyDesk trace files.

        AnyDesk is a remote desktop application and can be used by adversaries to get (persistent) access to a machine.
        Log files (.trace files) can be stored on various locations, based on target OS and client type.
        Timestamps in trace files do not carry a time zone designator (TZD) but are in fact UTC.

        Explicit peer identity and login messages also expose remote IDs and endpoints. These fields describe only
        the current log line; IDs and IPs from different lines are not correlated. A peer login does not by itself
        establish that a remote desktop session was accepted. Local and relay addresses are not remote peer addresses.

        References:
            - https://www.inversecos.com/2021/02/forensic-analysis-of-anydesk-logs.html
            - https://support.anydesk.com/knowledge/trace-files#trace-file-locations
            - https://www.synacktiv.com/en/publications/legitimate-rats-a-comprehensive-forensic-analysis-of-the-usual-suspects
        """
        for path, user in self.trace_files:
            for line in read_trace_lines(path):
                if not (line := line.strip()) or "* * * * * * * * * * * * * *" in line:
                    continue

                try:
                    level, ts_date, ts_time, message = line.split(" ", 3)

                    timestamp = datetime.strptime(f"{ts_date} {ts_time}", "%Y-%m-%d %H:%M:%S.%f").replace(
                        tzinfo=timezone.utc
                    )
                    # Normalize header spacing without flattening paragraphs in multiline dialogs.
                    message = re.sub(r"[ \t]{2,}", " ", f"{level} {message}")

                    yield self.RemoteAccessLogRecord(
                        ts=timestamp,
                        message=message,
                        source=path,
                        _target=self.target,
                        _user=user,
                        **parse_peer_details(message),
                    )
                except ValueError as e:
                    self.target.log.warning("Could not parse log line in file %s: '%s'", path, line)
                    self.target.log.debug("", exc_info=e)

    @export(record=ConnectionRecord)
    def connections(self) -> Iterator[ConnectionRecord]:
        """Yield connection-request events from ``connection_trace.txt``.

        Preserve incoming/outgoing direction, the original authorization value, remote alias and remote ID.
        ``User`` denotes manual acceptance and ``REJECTED`` denotes refusal; ``Passwd`` and ``Token`` describe
        authentication methods. Unknown authorization values are preserved. These are request events, not complete
        sessions: no session duration or successful remote-control activity is inferred.

        Timestamps have minute precision and no timezone marker; interpret them as UTC, as documented in forensic
        analyses. The alias column can repeat the remote ID when no alias is set.

        References:
            - https://support.anydesk.com/docs/what-are-trace-files
            - https://www.cybertriage.com/blog/dfir-next-steps-suspicious-anydesk-use/
            - https://github.com/AndrewRathbun/DFIRArtifactMuseum/tree/main/Windows/AnyDesk
        """
        for path, user in self.connection_files:
            for line in read_text_lines(path):
                if not (line := line.strip()):
                    continue
                try:
                    if not (match := RE_CONNECTION.fullmatch(line)):
                        raise ValueError("Unrecognized connection log format")  # noqa: TRY301
                    fields = match.groupdict()
                    fields["ts"] = parse_minute_timestamp(fields["ts"])
                    yield self.ConnectionRecord(**fields, message=line, source=path, _target=self.target, _user=user)
                except ValueError as e:
                    self.target.log.warning("Could not parse connection log line in file %s: %r", path, line)
                    self.target.log.debug("", exc_info=e)

    @export(record=ChatRecord)
    def chat(self) -> Iterator[ChatRecord]:
        """Yield timestamped chat blocks from default and configured AnyDesk chat directories.

        The filename identifies the remote device. Each timestamp header applies to a block, which may contain
        multiple messages without individual timestamps. ``block_ts`` is interpreted as UTC; it is not an exact
        message timestamp or a session start. Preserve the block text, including localized sender labels and
        multiline messages. Text without a valid header is returned with ``block_ts=None``.

        Chat can occur before a connection is accepted and does not prove a successful remote-control session.
        Absolute paths stored in ``user.conf`` under ``ad.privacy.chat.path`` are also searched within the target.
        Stored paths remain useful for historical logs even if the current logging mode disables or changes them.
        Relative configured paths are not resolved without a known base directory.

        References:
            - https://support.anydesk.com/docs/chat
            - https://www.cybertriage.com/blog/dfir-next-steps-suspicious-anydesk-use/
            - https://zenn.dev/attack_anatomy/articles/a12be2fc6d9cf9
        """
        for path, user in self.chat_files:
            block_ts = None
            lines = []
            remote_id = path.stem if path.stem.isascii() and path.stem.isdecimal() else None
            for line in read_text_lines(path):
                line = line.rstrip("\r\n")
                if match := RE_CHAT_HEADER.fullmatch(line):
                    if message := "\n".join(lines).strip("\n"):
                        yield self.ChatRecord(
                            block_ts=block_ts,
                            remote_id=remote_id,
                            message=message,
                            source=path,
                            _target=self.target,
                            _user=user,
                        )
                    lines = []
                    block_ts = None
                    try:
                        block_ts = parse_minute_timestamp(match[1])
                    except ValueError as e:
                        self.target.log.warning("Could not parse chat timestamp in file %s: %r", path, line)
                        self.target.log.debug("", exc_info=e)
                        lines.append(line)
                else:
                    lines.append(line)
            if message := "\n".join(lines).strip("\n"):
                yield self.ChatRecord(
                    block_ts=block_ts,
                    remote_id=remote_id,
                    message=message,
                    source=path,
                    _target=self.target,
                    _user=user,
                )

    @export(record=RemoteAccessFileTransferRecord)
    def filetransfer(self) -> Iterator[RemoteAccessFileTransferRecord]:
        """Parse AnyDesk filetransfer files.

        AnyDesk is a remote desktop application and can be used by adversaries to get (persistent) access to a machine.
        File transfer (``file_transfer_trace.txt``) files record upload and download activity from the local client's
        perspective. Preserve the method, status and direction labels as logged. File sizes are display strings,
        including the approximate ``~`` marker; no exact byte counts are inferred from rounded values.
        Timestamps in trace files do not carry a time zone designator (TZD) but are in fact UTC.
        """
        for path, user in self.filetransfer_files:
            for line in read_text_lines(path):
                if not (line := line.strip()):
                    continue

                try:
                    # Clipboard pads its method column with an extra tab; File Manager uses a single tab.
                    fields = [field.strip() for field in line.split("\t") if field.strip()]
                    if len(fields) != 5:
                        raise ValueError("Unrecognized file transfer column layout")  # noqa: TRY301
                    method, timestamp, status, direction, details = fields
                    timestamp = parse_minute_timestamp(timestamp)
                    if not (match := RE_FILE_TRANSFER_DETAILS.match(details)):
                        raise ValueError("Unrecognized file transfer detail format")  # noqa: TRY301
                    # Replace log lines tabs with spaces for readability
                    message = line.replace("\t", " ")

                    yield self.RemoteAccessFileTransferRecord(
                        ts=timestamp,
                        message=message,
                        method=method,
                        status=status,
                        direction=direction,
                        **match.groupdict(),
                        source=path,
                        _target=self.target,
                        _user=user,
                    )
                except ValueError as e:
                    self.target.log.warning("Could not parse log line in file %s: '%s'", path, line)
                    self.target.log.debug("", exc_info=e)


def read_trace_lines(path: TargetPath) -> Iterator[str]:
    """Keep the observed multiline disconnect dialog in one trace record."""
    pending = []
    with path.open("rt", errors="backslashreplace") as fh:
        for line in fh:
            line = line.rstrip("\r\n")
            if pending:
                # Date-shaped headers or known severity/context fields also delimit malformed timestamps.
                if RE_TRACE_HEADER.match(line) or "* * * * * * * * * * * * * *" in line:
                    yield "\n".join(pending)
                    pending = []
                else:
                    pending.append(line)
                    if line.rstrip().endswith(")."):
                        yield "\n".join(pending)
                        pending = []
                    continue

            header, separator, payload = line.partition(" - ")
            if (
                RE_TRACE_HEADER.match(line)
                and separator
                and header.split()[-1:] == ["gui.display_panel"]
                and payload.startswith("Showing the disconnect dialog (")
                and not payload.rstrip().endswith(").")
            ):
                pending = [line]
            else:
                yield line
    if pending:
        yield "\n".join(pending)


def read_text_lines(path: TargetPath) -> Iterator[str]:
    """Read UTF-8 exports or native UTF-16 logs, including BOM-less little-endian text."""
    with path.open("rb") as fh:
        prefix = fh.read(4)
        fh.seek(0)
        if prefix.startswith((b"\xff\xfe", b"\xfe\xff")):
            encoding = "utf-16"
        elif len(prefix) >= 4 and prefix[1] == prefix[3] == 0:
            encoding = "utf-16-le"
        else:
            encoding = "utf-8-sig"
        with TextIOWrapper(fh, encoding=encoding, errors="backslashreplace") as text:
            yield from text


def parse_minute_timestamp(value: str) -> datetime:
    return datetime.strptime(" ".join(value.split()), "%Y-%m-%d, %H:%M").replace(tzinfo=timezone.utc)


def parse_peer_details(message: str) -> dict[str, str | int]:
    """Extract explicit peer fields without correlating unrelated log lines or local/relay endpoints."""
    # The prefix includes level, process and thread information, and sometimes a fiber ID.
    header, separator, payload = message.partition(" - ")
    if not separator or header.split()[-1:] != ["anynet.any_socket"]:
        return {}
    if match := RE_PEER_ID.fullmatch(payload):
        return {"event_type": "peer_identity", **match.groupdict()}
    if match := RE_PEER_LOGIN.fullmatch(payload):
        endpoint = match["endpoint"]
        address, separator, port = endpoint.rpartition(":")
        if not separator or not port.isascii() or not port.isdecimal():
            return {}
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        elif ":" in address:
            # Unbracketed IPv6 is ambiguous: its final segment could be mistaken for a port.
            return {}
        try:
            address = str(ip_address(address))
            port = int(port)
            if not 0 <= port <= 65535:
                return {}
        except ValueError:
            return {}
        return {
            "event_type": "peer_login",
            "remote_ip": address,
            "remote_port": port,
            "relay_id": match["relay_id"],
        }
    return {}
