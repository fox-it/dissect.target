from __future__ import annotations

import lzma
import sys
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.cstruct import cstruct
from dissect.util import ts
from dissect.util.compression import lz4
from flow.record import fieldtypes

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.logging import get_logger
from dissect.target.helpers.record import TargetRecordDescriptor
from dissect.target.helpers.utils import IntEnumMissing
from dissect.target.plugin import Plugin, export

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from dissect.target.target import Target


if sys.version_info >= (3, 14):
    from compression import zstd  # novermin
else:
    from backports import zstd


log = get_logger(__name__)

# The events have undocumented fields that are not part of the record
JournalRecord = TargetRecordDescriptor(
    "linux/log/journal",
    [
        ("datetime", "ts"),
        # User Journal fields
        ("string", "message"),
        ("string", "message_id"),
        ("string", "priority"),
        ("path", "code_file"),
        ("varint", "code_line"),
        ("string", "code_func"),
        ("varint", "errno"),
        ("string", "invocation_id"),
        ("string", "user_invocation_id"),
        ("string", "syslog_facility"),
        ("string", "syslog_identifier"),
        ("varint", "syslog_pid"),
        ("string", "syslog_raw"),
        ("string", "documentation"),
        ("varint", "tid"),
        ("string", "unit"),
        ("string", "user_unit"),
        # Trusted Journal fields
        ("varint", "pid"),
        ("varint", "uid"),
        ("varint", "gid"),
        ("string", "comm"),
        ("path", "exe"),
        ("string", "cmdline"),
        ("string", "cap_effective"),
        ("varint", "audit_session"),
        ("varint", "audit_loginuid"),
        ("path", "systemd_cgroup"),
        ("string", "systemd_slice"),
        ("string", "systemd_unit"),
        ("string", "systemd_user_unit"),
        ("string", "systemd_user_slice"),
        ("string", "systemd_session"),
        ("string", "systemd_owner_uid"),
        ("string", "selinux_context"),
        ("string", "kernel_boot_id"),
        ("string", "machine_id"),
        ("string", "systemd_invocation_id"),
        ("string", "transport"),
        ("string", "stream_id"),
        ("string", "line_break"),
        ("string", "namespace"),
        ("string", "runtime_scope"),
        # Kernel Journal fields
        ("string", "kernel_device"),
        ("string", "kernel_subsystem"),
        ("string", "udev_sysname"),
        ("path", "udev_devnode"),
        ("path", "udev_devlink"),
        # Other fields
        ("string", "journal_hostname"),
        ("path", "source"),
    ],
)

journal_def = """
#define HEADER_SIGNATURE b"LPKSHHRH"

typedef uint8 uint8_t;
typedef uint32 le32_t;
typedef uint64 le64_t;

enum State : uint8_t {
    OFFLINE   =  0,
    ONLINE    =  1,
    ARCHIVED  =  2,
    UNKNOWN
};

union sd_id128_t {
    uint8_t   bytes[16];
    uint64_t  qwords[2];
};

flag IncompatibleFlag : le32_t {
    HEADER_INCOMPATIBLE_COMPRESSED_XZ   = 1,
    HEADER_INCOMPATIBLE_COMPRESSED_LZ4  = 2,
    HEADER_INCOMPATIBLE_KEYED_HASH      = 4,
    HEADER_INCOMPATIBLE_COMPRESSED_ZSTD = 8,
    HEADER_INCOMPATIBLE_COMPACT         = 16,             // indicates that the Journal file uses the new binary format
};

struct Header {
    char              signature[8];
    le32_t            compatible_flags;
    IncompatibleFlag  incompatible_flags;
    State             state;
    uint8_t           reserved[7];
    sd_id128_t        file_id;
    sd_id128_t        machine_id;
    sd_id128_t        tail_entry_boot_id;
    sd_id128_t        seqnum_id;
    le64_t            header_size;
    le64_t            arena_size;
    le64_t            data_hash_table_offset;
    le64_t            data_hash_table_size;
    le64_t            field_hash_table_offset;
    le64_t            field_hash_table_size;
    le64_t            tail_object_offset;
    le64_t            n_objects;
    le64_t            n_entries;
    le64_t            tail_entry_seqnum;
    le64_t            head_entry_seqnum;
    le64_t            entry_array_offset;
    le64_t            head_entry_realtime;
    le64_t            tail_entry_realtime;
    le64_t            tail_entry_monotonic;
    le64_t            n_data;
    le64_t            n_fields;
    le64_t            n_tags;
    le64_t            n_entry_arrays;
    le64_t            data_hash_chain_depth;
    le64_t            field_hash_chain_depth;
    le32_t            tail_entry_array_offset;
    le32_t            tail_entry_array_n_entries;
    le64_t            tail_entry_offset;
};

enum ObjectType : uint8 {
    OBJECT_UNUSED,
    OBJECT_DATA,
    OBJECT_FIELD,
    OBJECT_ENTRY,
    OBJECT_DATA_HASH_TABLE,
    OBJECT_FIELD_HASH_TABLE,
    OBJECT_ENTRY_ARRAY,
    OBJECT_TAG,
    _OBJECT_TYPE_MAX
};

flag ObjectFlag : uint8 {
    OBJECT_UNCOMPRESSED      =  0,
    OBJECT_COMPRESSED_XZ     =  1,
    OBJECT_COMPRESSED_LZ4    =  2,
    OBJECT_COMPRESSED_ZSTD   =  4,
    _OBJECT_COMPRESSED_MASK  =  7
};

struct ObjectHeader {
    ObjectType  type;                                     // The type field is one of the object types listed above
    uint8_t     flags;                                    // If DATA object the value is ObjectFlag
    uint8_t     reserved[6];
    le64_t      size;                                     // The size field encodes the size of the object including all its headers and payload
};


// The objects below don't include the variable length data that follows them, such as the payload of a DATA object.
// That data is read separately, as reading it at once could allocate a lot of memory if the size of the object is corrupt.

// The first four members are copied from ObjectHeader, so that the size can be used as the length of payload.
// The type is read before the object, to check that it is a DATA object.
struct DataObject {
    // ObjectType  type;
    ObjectFlag  flags;
    uint8_t     reserved[6];
    le64_t      size;
    le64_t      hash;
    le64_t      next_hash_offset;
    le64_t      next_field_offset;
    le64_t      entry_offset;
    le64_t      entry_array_offset;
    le64_t      n_entries;                                // The number of entries that refer to this object
    // char     payload[size - 64];                       // Data objects carry actual field data in the payload[] array.
};

// If the HEADER_INCOMPATIBLE_COMPACT flag is set, two extra fields are stored to allow immediate access
// to the tail entry array in the DATA object's entry array chain.
struct DataObject_Compact {
    // ObjectType  type;
    ObjectFlag  flags;
    uint8_t     reserved[6];
    le64_t      size;
    le64_t      hash;
    le64_t      next_hash_offset;
    le64_t      next_field_offset;
    le64_t      entry_offset;
    le64_t      entry_array_offset;
    le64_t      n_entries;                                // The number of entries that refer to this object
    le32_t      tail_entry_array_offset;
    le32_t      tail_entry_array_n_entries;
    // char     payload[size - 72];                       // Data objects carry actual field data in the payload[] array.
};

// The first four members are copied from ObjectHeader, so that the size can be used as the length of items.
// If the HEADER_INCOMPATIBLE_COMPACT flag is set, DATA object offsets are stored as 32-bit integers instead of 64bit
// and the unused hash field per data object is not stored anymore.
struct EntryObject {
    ObjectType  type;
    uint8_t     flags;
    uint8_t     reserved[6];
    le64_t      size;
    le64_t      seqnum;
    le64_t      realtime;
    le64_t      monotonic;
    sd_id128_t  boot_id;
    le64_t      xor_hash;
    // struct { le64_t object_offset; le64_t hash; }  items[(size - 64) / 16];
    // struct { le32_t object_offset; }               items[(size - 64) / 4];   // HEADER_INCOMPATIBLE_COMPACT
};

// The first four members are copied from ObjectHeader, so that the size can be used as the length of
// entry_object_offsets. The type is read before the object, to check that it is an ENTRY_ARRAY object.
struct EntryArrayObject {
    // ObjectType  type;
    uint8_t     flags;
    uint8_t     reserved[6];
    le64_t      size;
    le64_t      next_entry_array_offset;
    // le64_t   entry_object_offsets[(size - 24) / 8];
    // le32_t   entry_object_offsets[(size - 24) / 4];                              // HEADER_INCOMPATIBLE_COMPACT
};
"""  # noqa: E501

c_journal = cstruct().load(journal_def)

# Objects are small and mostly stored in the order in which we read them, so buffering prevents a lot of small reads
JOURNAL_BUFFER_SIZE = 128 * 1024

# Upper bound for the number of data objects to remember for a single journal file
MAX_CACHED_DATA_OBJECTS = 4096


class JournalMessagePriority(IntEnumMissing):
    """Journal message priority enum.

    References:
        - https://wiki.archlinux.org/title/Systemd/Journal
    """

    EMERG = 0
    ALERT = 1
    CRIT = 2
    ERR = 3
    WARNING = 4
    NOTICE = 5
    INFO = 6
    DEBUG = 7


def get_optional(value: str, to_type: Callable) -> Any | None:
    """Return the value if True, otherwise return None."""
    if not value:
        return None

    try:
        return to_type(value)

    except ValueError as e:
        log.error("Unable to cast '%s' to %s", value, to_type)  # noqa: TRY400
        log.debug("", exc_info=e)
        return None


# Sometimes stringy None is inserted by external tools like Ansible
def int_or_none(value: str) -> int | None:
    return get_optional(value, int) if value != "None" else None


class JournalFile:
    """Parse Systemd Journal file format.

    References:
        - https://github.com/systemd/systemd/blob/206f0f397edf1144c63a158fb30f496c3e89f256/docs/JOURNAL_FILE_FORMAT.md
        - https://github.com/libyal/dtformats/blob/c4fc2b8102702c64b58f145971821986bf74e6c0/documentation/Systemd%20journal%20file%20format.asciidoc
    """

    def __init__(self, fh: Path | BinaryIO, target: Target):
        if isinstance(fh, Path):
            self.path = fh
            self.fh = fh.open("rb", buffering=JOURNAL_BUFFER_SIZE)
        else:
            self.path = None
            self.fh = fh

        self.target = target

        try:
            self.header = c_journal.Header(self.fh)
        except EOFError as e:
            raise ValueError(f"Invalid systemd Journal file: {e}")

        if self.header.signature != c_journal.HEADER_SIGNATURE:
            raise ValueError(f"Journal file has invalid magic header: {self.header.signature!r}'")

        # The name is None for an unknown state, use the number instead
        self.state = (self.header.state.name or str(self.header.state.value)).lower()
        self.entries = self.header.n_entries

        flags = self.header.incompatible_flags
        self.compact = bool(flags & c_journal.IncompatibleFlag.HEADER_INCOMPATIBLE_COMPACT)
        # The compression algorithms that the objects in the file may use
        self.compression = [
            name
            for flag, name in (
                (c_journal.IncompatibleFlag.HEADER_INCOMPATIBLE_COMPRESSED_XZ, "xz"),
                (c_journal.IncompatibleFlag.HEADER_INCOMPATIBLE_COMPRESSED_LZ4, "lz4"),
                (c_journal.IncompatibleFlag.HEADER_INCOMPATIBLE_COMPRESSED_ZSTD, "zstd"),
            )
            if flags & flag
        ]

        self._offset_type = c_journal.le32_t if self.compact else c_journal.le64_t
        self._data_type = c_journal.DataObject_Compact if self.compact else c_journal.DataObject
        self._data_header_size = 72 if self.compact else 64

    def __str__(self) -> str:
        path = self.path or getattr(self.fh, "name", self.fh)
        return (
            f"<JournalFile path={path} state={self.state} entries={self.entries} "
            f"compression={','.join(self.compression) or None} compact={self.compact}>"
        )

    def _read(self, size: int) -> bytes:
        """Read exactly ``size`` bytes at the current position.

        Large sizes are read in chunks, as reading a corrupt size at once can allocate an excessive amount of memory.
        """
        if size <= JOURNAL_BUFFER_SIZE:
            buf = self.fh.read(size)
        else:
            chunks = []
            remaining = size
            while remaining and (chunk := self.fh.read(min(remaining, JOURNAL_BUFFER_SIZE))):
                chunks.append(chunk)
                remaining -= len(chunk)
            buf = b"".join(chunks)

        if len(buf) != size:
            raise EOFError(f"Read {len(buf)} bytes, but expected {size}")

        return buf

    def _read_offsets(self, size: int) -> list[int]:
        """Read an array of offsets of ``size`` bytes at the current position."""
        count = max(0, size) // len(self._offset_type)
        return self._offset_type[count](self._read(count * len(self._offset_type)))

    def decode_value(self, data: bytes) -> tuple[str, Any] | None:
        """Decode the given bytes to the name and value of a record field, or ``None`` if the record doesn't have it."""
        key, value = data.split(b"=", 1)
        key = key.decode(errors="surrogateescape").lstrip().lstrip("_").lower()

        # Some fields have a different name in the record, and the plugin sets ts and source itself
        name = {"boot_id": "kernel_boot_id", "hostname": "journal_hostname", "ts": None, "source": None}.get(key, key)

        if (field := JournalRecord.fields.get(name)) is None:
            return None

        value = value.decode(errors="surrogateescape").rstrip()

        if field.name == "priority":
            value = int_or_none(value)
            value = JournalMessagePriority(value).name.lower() if value is not None else None
        elif field.typename == "varint":
            value = int_or_none(value)
        elif field.typename == "path":
            value = get_optional(value, self.target.fs.path)

        # Already convert to the type of the record field, so this is done once for values that are used by many entries
        return field.name, field.type(value) if value is not None else None

    def __iter__(self) -> Iterator[dict[str, Any]]:
        """Iterate over the entry objects and yield the record fields of every entry."""
        offset = self.header.entry_array_offset
        seen = set()

        # Journal files deduplicate values, so most items of an entry refer to a small set of shared data objects, e.g.
        # the hostname or boot ID. Remember the most recent ones, so we don't have to read and decode them again.
        parse_data_object = lru_cache(maxsize=MAX_CACHED_DATA_OBJECTS)(self._parse_data_object)

        while offset != 0:
            if offset in seen:
                self.target.log.warning(
                    "Entry array at offset 0x%X was already read, the journal file is corrupt: %s",
                    offset,
                    self,
                )
                break

            seen.add(offset)
            self.fh.seek(offset)

            # Break if the journal file is truncated
            if not (object_type_byte := self.fh.read(1)):
                self.target.log.warning("Journal file is truncated at 0x%X", offset)
                break
            object_type = object_type_byte[0]

            if object_type == c_journal.ObjectType.OBJECT_UNUSED:
                self.target.log.warning(
                    "ObjectType OBJECT_UNUSED encountered for next OBJECT_ENTRY_ARRAY offset at 0x%X. "
                    "This indicates allocated space in the journal file which is not used yet.",
                    offset,
                )
                break

            elif object_type != c_journal.ObjectType.OBJECT_ENTRY_ARRAY:
                raise ValueError(f"Expected OBJECT_ENTRY_ARRAY or OBJECT_UNUSED at offset {offset}")

            entry_array_object = c_journal.EntryArrayObject(self.fh)

            for entry_object_offset in self._read_offsets(entry_array_object.size - 24):
                if entry_object_offset:
                    yield from self._parse_entry_object(entry_object_offset, parse_data_object)

            offset = entry_array_object.next_entry_array_offset

    def _parse_entry_object(
        self, offset: int, parse_data_object: Callable[[int], tuple[str, Any] | None]
    ) -> Iterator[dict]:
        self.fh.seek(offset)

        try:
            entry = c_journal.EntryObject(self.fh)
            event = {"ts": ts.from_unix_us(entry.realtime)}

            if self.compact:
                object_offsets = self._read_offsets(entry.size - 64)
            else:
                # Every offset is followed by a hash, ignore a partial item at the end
                object_offsets = self._read_offsets((entry.size - 64) // 16 * 16)[::2]

        except (EOFError, OverflowError) as e:
            # An OverflowError means that the timestamp is out of range
            self.target.log.warning("Unable to read Journal EntryObject at offset %s in: %s", offset, self)
            self.target.log.debug("", exc_info=e)
            return

        for object_offset in object_offsets:
            try:
                item = parse_data_object(object_offset)

            except Exception as e:
                self.target.log.warning(
                    "Journal DataObject could not be parsed at offset %s in %s",
                    object_offset,
                    self,
                )
                self.target.log.debug("", exc_info=e)
                continue

            if item:
                name, value = item
                event[name] = value

        yield event

    def _parse_data_object(self, offset: int) -> tuple[str, Any] | None:
        """Return the name and value of the DATA object at the given offset, or ``None`` if there is nothing to use."""
        self.fh.seek(offset)

        if self.fh.read(1)[0] != c_journal.ObjectType.OBJECT_DATA:
            return None

        data_object = self._data_type(self.fh)
        if data_object.size <= self._data_header_size:
            return None

        data = self._read(data_object.size - self._data_header_size)

        if flags := data_object.flags:
            if flags & c_journal.ObjectFlag.OBJECT_COMPRESSED_XZ:
                data = lzma.decompress(data)

            elif flags & c_journal.ObjectFlag.OBJECT_COMPRESSED_LZ4:
                data = lz4.decompress(data[8:])

            elif flags & c_journal.ObjectFlag.OBJECT_COMPRESSED_ZSTD:
                data = zstd.decompress(data)

        return self.decode_value(data)


class JournalPlugin(Plugin):
    """Systemd Journal plugin."""

    JOURNAL_PATHS = ("/var/log/journal",)  # TODO: /run/systemd/journal
    JOURNAL_GLOB = "*/*.journal*"  # The extensions .journal and .journal~

    def __init__(self, target: Target):
        super().__init__(target)
        self.journal_files = []

        for journal_path in self.JOURNAL_PATHS:
            self.journal_files.extend(self.target.fs.path(journal_path).glob(self.JOURNAL_GLOB))

    def check_compatible(self) -> None:
        if not self.journal_files:
            raise UnsupportedPluginError("No journald files found")

    @export(record=JournalRecord)
    def journal(self) -> Iterator[JournalRecord]:
        """Return the contents of Systemd Journal log files.

        References:
            - https://wiki.archlinux.org/title/Systemd/Journal
            - https://github.com/systemd/systemd/blob/9203abf79f1d05fdef9b039e7addf9fc5a27752d/man/systemd.journal-fields.xml
        """
        for journal_file in self.journal_files:
            if not journal_file.is_file():
                self.target.log.warning("Unable to parse journal file as it is not a file: %s", journal_file)
                continue

            try:
                journal = JournalFile(journal_file, self.target)

            except Exception as e:
                self.target.log.warning("Unable to parse journal file structure: %s: %s", journal_file, str(e))
                self.target.log.debug("", exc_info=e)
                continue

            source = fieldtypes.path(journal_file)

            try:
                for entry in journal:
                    yield JournalRecord(
                        **entry,
                        source=source,
                        _target=self.target,
                    )

            except Exception as e:
                self.target.log.warning("Unable to read remaining entries of journal file: %s: %s", journal_file, e)
                self.target.log.debug("", exc_info=e)
