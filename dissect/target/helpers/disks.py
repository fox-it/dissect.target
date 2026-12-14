"""Find out how the disks of a machine belong together.

Hardware RAID controllers often don't store the RAID configuration on the disks. These helpers find the configuration
of a RAID0 set from the partitions and filesystems on it, and only accept it if there is exactly one that fits.
"""

from __future__ import annotations

import hashlib
import itertools
import stat
import struct
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.stream import AlignedStream
from dissect.volume.disk import Disk
from dissect.volume.disk.schemes import GPT
from dissect.volume.raid.raid import PhysicalDisk, VirtualDisk
from dissect.volume.raid.stream import Level

from dissect.target import filesystem, volume
from dissect.target.containers.raw import RawContainer
from dissect.target.exceptions import FilesystemError, LoaderError

if TYPE_CHECKING:
    from dissect.target.container import Container
    from dissect.target.filesystem import Filesystem

KiB = 1024
MiB = 1024 * KiB

STRIPE_SIZES = (64 * KiB, 128 * KiB, 256 * KiB, 512 * KiB, 1 * MiB)
MAX_DATA_OFFSET = 4 * MiB
MAX_SIZE_DIFFERENCE = 0.05
# An attempt with the wrong configuration can make a parser follow garbage, so limit what it can read
READ_LIMIT = 32 * MiB


class LimitedStream(AlignedStream):
    """A stream that can only be read up to a limit, and that remembers why reading failed.

    Parsers can hide read errors, which would look like a disk that doesn't fit.
    """

    def __init__(self, fh: BinaryIO, size: int):
        self._fh = fh
        self.remaining = READ_LIMIT
        self.error: Exception | None = None
        super().__init__(size)

    def _read(self, offset: int, length: int) -> bytes:
        self.remaining -= length
        if self.remaining < 0:
            raise EOFError("Read limit exceeded")

        try:
            self._fh.seek(offset)
            return self._fh.read(length)
        except Exception as e:
            self.error = e
            raise


def open_raid0(disks: list[Container], stripe_size: int, data_offset: int = 0) -> Container:
    """Open a RAID0 set as a single disk.

    Args:
        disks: The disks in stripe order.
        stripe_size: The stripe size in bytes.
        data_offset: The start of the data on every disk in bytes.
    """
    # Hardware controllers use the same number of whole stripes on every disk
    size = (min(disk.size for disk in disks) - data_offset) // stripe_size * stripe_size
    if size <= 0:
        raise LoaderError("RAID0 disks are smaller than one stripe")

    virtual_disk = VirtualDisk(
        name="",
        uuid="",
        size=size * len(disks),
        level=Level.RAID0,
        layout=0,
        stripe_size=stripe_size,
        num_disks=len(disks),
        disk_map={i: (0, PhysicalDisk(disk, data_offset, size)) for i, disk in enumerate(disks)},
    )
    return RawContainer(virtual_disk.open())


def combine_disks(disks: list[Container]) -> list[Container]:
    """Return the disks as the machine saw them.

    Copies of the same disk become one disk, and so do the disks of a RAID0 set.

    Raises:
        LoaderError: If it's not certain how the disks belong together.
    """
    if len(disks) < 2:
        return disks

    fingerprints = [_fingerprint(disk) for disk in disks]
    if fingerprints[0] and len(set(fingerprints)) == 1:
        return disks[:1]

    known = [fingerprint for fingerprint in fingerprints if fingerprint]
    if len(set(known)) != len(known):
        raise LoaderError("Some of the disks are copies of each other")

    has_table = [_has_partition_table(disk) for disk in disks]
    complete = [_is_complete(disk) for disk in disks]
    # A single partition table that describes only its own disk means that the other disks aren't striped with it
    if all(complete) or (has_table.count(True) == 1 and complete[has_table.index(True)]):
        return disks

    if found := find_raid0(disks):
        if len(found) == 1:
            return [open_raid0(*found[0])]
        raise LoaderError("More than one RAID0 configuration fits the disks")

    raise LoaderError("Unable to determine how the disks belong together")


def find_raid0(disks: list[Container]) -> list[tuple[list[Container], int, int]]:
    """Return every RAID0 configuration that fits, as arguments for :func:`open_raid0`."""
    sizes = [disk.size for disk in disks]
    if max(sizes) - min(sizes) > max(sizes) * MAX_SIZE_DIFFERENCE:
        return []

    result = []
    offsets = sorted({0}.union(*map(_find_gpt_offsets, disks)))
    for offset, stripe_size, order in itertools.product(offsets, STRIPE_SIZES, itertools.permutations(disks)):
        # The partition table is on the first disk
        if _read_at(order[0], offset + 510, 2) != b"\x55\xaa" or min(sizes) < offset + stripe_size:
            continue

        configuration = (list(order), stripe_size, offset)
        disk = open_raid0(*configuration)
        if _check_disk(disk, beyond=disk.size // len(disks)):
            result.append(configuration)

    return result


def _read_at(fh: BinaryIO, offset: int, length: int) -> bytes:
    fh.seek(offset)
    return fh.read(length)


def _fingerprint(disk: Container) -> bytes | None:
    """Return a hash of samples of the disk, or ``None`` if there is too little data on it."""
    samples = [_read_at(disk, max(disk.size - 64 * KiB, 0) * i // 15 // 4096 * 4096, 64 * KiB) for i in range(16)]
    if sum(map(any, samples)) < 2:
        return None
    return hashlib.sha256(b"".join(samples)).digest()


def _find_gpt_offsets(disk: Container) -> set[int]:
    """Find partition tables that don't start at the first sector, because the controller reserved space before it."""
    head = _read_at(disk, 0, MAX_DATA_OFFSET)
    offsets = set()
    position = -1
    while (position := head.find(b"EFI PART", position + 1)) != -1:
        for sector_size in (512, 4096):
            offset = position - sector_size
            if offset >= 0 and offset % 512 == 0 and head[offset + 510 : offset + 512] == b"\x55\xaa":
                offsets.add(offset)
    return offsets


def _has_partition_table(disk: Container) -> bool:
    try:
        return bool(Disk(disk).partitions)
    except Exception:
        return False


def _is_complete(disk: Container) -> bool:
    """Return whether the disk is complete by itself, and not a part of a RAID0 set."""
    if _has_partition_table(disk):
        return _check_disk(disk)

    if volume.is_lvm_volume(disk) or volume.is_encrypted(disk):
        return True

    return _check_volumes([disk])


def _check_disk(disk: Container, beyond: int = 0) -> bool:
    """Return whether the partition table and the filesystems on a disk are consistent with the disk.

    Args:
        disk: The disk to check.
        beyond: Only accept the disk if a filesystem after this offset is consistent. This proves that a disk was
            correctly combined from disks of this size.
    """
    stream = LimitedStream(disk, disk.size)
    try:
        result = _check_partitions(stream, beyond)
    except Exception:
        result = False

    if stream.error:
        raise LoaderError("Unable to read the disks") from stream.error
    return result and stream.remaining >= 0


def _check_partitions(fh: LimitedStream, beyond: int) -> bool:
    disk = Disk(fh)
    end = max(partition.offset + partition.size for partition in disk.partitions)
    if end > fh.size:
        return False

    if isinstance(disk.scheme, GPT):
        # The backup has to be where the GPT says it is
        lba = disk.scheme.gpt.backup_lba
        backup = _read_at(fh, lba * disk.sector_size, 32)
        if backup[:8] != b"EFI PART" or struct.unpack_from("<Q", backup, 24)[0] != lba:
            return False
        if not beyond:
            return True
    elif not beyond and end < fh.size * (1 - MAX_SIZE_DIFFERENCE):
        # An MBR has no backup, so it has to describe the whole disk
        return False

    consistent = False
    for partition in disk.partitions:
        if _check_volumes([partition.open()]) and partition.offset + partition.size > beyond:
            consistent = True
    return consistent


def _check_volumes(fhs: list[BinaryIO]) -> bool:
    """Return whether there is a filesystem on any of the volumes, or on a logical volume on them.

    Raises an exception if a filesystem is not consistent.
    """
    result = False
    for fh in fhs:
        if volume.is_lvm_volume(fh):
            logical_volumes = [lv for lvm in volume.open_lvm([fh]) for lv in lvm.volumes]
            result |= _check_volumes(logical_volumes)
            continue

        try:
            fs = filesystem.open(fh)
        except FilesystemError as e:
            if e.__cause__:
                raise
            # Not a filesystem, such as swap
            continue

        _check_filesystem(fs)
        result = True
    return result


def _check_filesystem(fs: Filesystem) -> None:
    """Check metadata that is spread over the filesystem, because the first part is also correct on a single disk."""
    if not fs.get("/").listdir():
        raise FilesystemError("Root directory is empty")

    if fs.__type__ == "ext":
        _check_ext(fs)
    elif fs.__type__ == "ntfs":
        _check_ntfs(fs)


def _check_ext(fs: Filesystem) -> None:
    """Check that directories refer to themselves and their parent, and that inodes have the type of their entry."""
    queue = [(fs.extfs.get(2), 2)]
    inodes = 0
    for node, parent in queue:
        entries = list(itertools.islice(node.iterdir(), 1024))
        if [(entry.filename, entry.inum) for entry in entries[:2]] != [(".", node.inum), ("..", parent)]:
            raise FilesystemError(f"Invalid directory: {node.inum}")

        for entry in entries[2:]:
            if entry.filetype and stat.S_IFMT(entry.inode.i_mode) != entry.filetype:
                raise FilesystemError(f"Invalid inode: {entry.inum}")
            if entry.filetype == stat.S_IFDIR and len(queue) < 64:
                queue.append((entry, node.inum))

        inodes += len(entries)
        if inodes >= 1024:
            break


def _check_ntfs(fs: Filesystem) -> None:
    """Check that records from all over the MFT are where they should be."""
    record_size = fs.ntfs._record_size
    mft = fs.ntfs.mft.get(0).open()
    count = mft.size // record_size
    for number in sorted({i * (count - 1) // 63 for i in range(64)}):
        record = _read_at(mft, number * record_size, record_size)
        if number and not any(record):
            # Never used
            continue

        sequence_offset, sequence_count = struct.unpack_from("<HH", record, 4)
        sequence = record[sequence_offset : sequence_offset + 2]
        if record[:4] != b"FILE" or any(record[i * 512 - 2 : i * 512] != sequence for i in range(1, sequence_count)):
            raise FilesystemError(f"Invalid MFT record: {number}")
        # Since NTFS 3.1 records have their own number
        if sequence_offset >= 0x30 and struct.unpack_from("<I", record, 0x2C)[0] != number:
            raise FilesystemError(f"Invalid MFT record number: {number}")
