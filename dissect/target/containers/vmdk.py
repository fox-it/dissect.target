from __future__ import annotations

import io
from typing import TYPE_CHECKING, BinaryIO

from dissect.hypervisor import vmdk

from dissect.target.container import Container
from dissect.target.helpers.imagefile import small_reads

if TYPE_CHECKING:
    from pathlib import Path


class VmdkContainer(Container):
    """VMware virtual hard disks."""

    __type__ = "vmdk"

    def __init__(self, fh: BinaryIO | Path, *args, **kwargs):
        self.vmdk = vmdk.VMDK(fh)

        # Read the files that were opened for a path in small blocks, also those of extents and parent disks
        self._opened = []
        given = [id(f) for f in (fh if isinstance(fh, list) else [fh])]
        disks = list(self.vmdk.disks)
        for disk in disks:
            if id(disk.fh) not in given:
                disk.fh = small_reads(disk.fh)
                self._opened.append(disk.fh)
            if parent := getattr(disk, "parent", None):
                disks.extend(parent.disks)

        super().__init__(fh, self.vmdk.size, *args, **kwargs)

    @staticmethod
    def _detect_fh(fh: BinaryIO, original: list | BinaryIO) -> bool:
        return fh.read(4) in (b"KDMV", b"COWD", b"# Di")

    @staticmethod
    def detect_path(path: Path, original: list | BinaryIO) -> bool:
        return path.suffix.lower().endswith(".vmdk")

    def read(self, length: int) -> bytes:
        return self.vmdk.read(length)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self.vmdk.seek(offset, whence)

    def tell(self) -> int:
        return self.vmdk.tell()

    def close(self) -> None:
        for fh in self._opened:
            fh.close()
