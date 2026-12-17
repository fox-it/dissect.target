from __future__ import annotations

import io
from typing import TYPE_CHECKING, BinaryIO

from dissect.hypervisor.disk import c_qcow2, qcow2

from dissect.target.container import Container
from dissect.target.helpers.imagefile import small_reads

if TYPE_CHECKING:
    from pathlib import Path


class QCow2Container(Container):
    __type__ = "qcow2"

    def __init__(
        self,
        fh: BinaryIO | Path,
        data_file: BinaryIO | None = None,
        backing_file: BinaryIO | None = None,
        *args,
        **kwargs,
    ):
        self.qcow2 = qcow2.QCow2(fh, data_file, backing_file)
        self._opened = []
        if not hasattr(fh, "read"):
            self._small_reads(self.qcow2, data_file is None, backing_file is None)

        self.stream = self.qcow2.open()

        super().__init__(fh, self.qcow2.size, *args, **kwargs)

    def _small_reads(self, disk: qcow2.QCow2, data_file: bool = True, backing_file: bool = True) -> None:
        """Read the files that were opened for a path in small blocks."""
        disk.fh = small_reads(disk.fh)
        self._opened.append(disk.fh)

        if not disk.needs_data_file:
            disk.data_file = disk.fh
        elif data_file:
            disk.data_file = small_reads(disk.data_file)
            self._opened.append(disk.data_file)

        if disk.has_backing_file and backing_file:
            if isinstance(disk.backing_file, qcow2.QCow2Stream):
                self._small_reads(disk.backing_file.qcow2)
            else:
                disk.backing_file = small_reads(disk.backing_file)
                self._opened.append(disk.backing_file)

    @staticmethod
    def _detect_fh(fh: BinaryIO, original: list | BinaryIO) -> bool:
        return fh.read(4) == c_qcow2.QCOW2_MAGIC_BYTES

    @staticmethod
    def detect_path(path: Path, original: list | BinaryIO) -> bool:
        return path.suffix.lower() == ".qcow2"

    def read(self, length: int) -> bytes:
        return self.stream.read(length)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self.stream.seek(offset, whence)

    def tell(self) -> int:
        return self.stream.tell()

    def close(self) -> None:
        self.stream.close()
        for fh in self._opened:
            fh.close()
