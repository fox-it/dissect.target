from __future__ import annotations

from typing import TYPE_CHECKING, Any, NamedTuple

from dissect.target.helpers.certificate import COMMON_CERTIFICATE_FIELDS
from dissect.target.helpers.record import TargetRecordDescriptor
from dissect.target.plugin import NamespacePlugin, export

if TYPE_CHECKING:
    import re
    from collections.abc import Iterator
    from pathlib import Path

    from flow.record import Record

    from dissect.target.target import Target

WebserverAccessLogRecord = TargetRecordDescriptor(
    "application/webserver/log/access",
    [
        ("datetime", "ts"),
        ("string", "webserver"),
        ("string", "remote_user"),
        ("net.ipaddress", "remote_ip"),
        ("net.ipaddress", "local_ip"),
        ("varint", "pid"),
        ("string", "method"),
        ("uri", "uri"),
        ("string", "query"),
        ("string", "protocol"),
        ("varint", "status_code"),
        ("varint", "bytes_sent"),
        ("uri", "referer"),
        ("string", "useragent"),
        ("varint", "response_time_ms"),
        ("path", "source"),
    ],
)

WebserverErrorLogRecord = TargetRecordDescriptor(
    "application/webserver/log/error",
    [
        ("datetime", "ts"),
        ("string", "webserver"),
        ("net.ipaddress", "remote_ip"),
        ("varint", "pid"),
        ("string", "module"),
        ("string", "level"),
        ("string", "error_source"),
        ("string", "error_code"),
        ("string", "message"),
        ("path", "source"),
    ],
)

WebserverHostRecord = TargetRecordDescriptor(
    "application/webserver/host",
    [
        ("datetime", "ts"),
        ("string", "webserver"),
        ("string", "server_name"),
        ("varint", "server_port"),
        ("path", "root_path"),
        ("path", "access_log_config"),
        ("path", "error_log_config"),
        ("path", "tls_certificate"),
        ("path", "tls_key"),
        ("path", "source"),
    ],
)

WebserverCertificateRecord = TargetRecordDescriptor(
    "application/webserver/host/certificate",
    [
        ("datetime", "ts"),
        ("string", "webserver"),
        *COMMON_CERTIFICATE_FIELDS,
        ("string", "host"),
        ("path", "source"),
    ],
)


class LogFormat(NamedTuple):
    name: str
    pattern: re.Pattern
    timestamp: str | list[str] | None = None


def build_log_record(descriptor: TargetRecordDescriptor, target: Target, source: Path, **fields: Any) -> Record | None:
    """Build a log record for one line of ``source``.

    A value its field type rejects (an invalid URI, IP address or number in a log line) is dropped
    from the record with a warning, so one malformed line costs that value instead of ending the
    iteration over the rest of the log files. Returns ``None`` when the record cannot be built at all.
    """
    try:
        return descriptor(**fields, source=source, _target=target)
    except (ValueError, TypeError):
        pass

    dropped = []
    for name, value in fields.items():
        if value is None:
            continue
        try:
            descriptor(**{name: value})
        except (ValueError, TypeError):
            dropped.append(name)

    for name in dropped:
        fields[name] = None

    try:
        record = descriptor(**fields, source=source, _target=target)
    except (ValueError, TypeError) as e:
        target.log.warning("Could not create a record for a log line in %s", source)
        target.log.debug("", exc_info=e)
        return None

    target.log.warning("Dropped unparsable value(s) for %s from a log line in %s", ", ".join(dropped), source)
    return record


class WebserverPlugin(NamespacePlugin):
    __namespace__ = "webserver"

    @export(record=[WebserverAccessLogRecord, WebserverErrorLogRecord])
    def logs(self) -> Iterator[WebserverAccessLogRecord | WebserverErrorLogRecord]:
        """Returns log file records from installed webservers."""
        yield from self.access()
        yield from self.error()
