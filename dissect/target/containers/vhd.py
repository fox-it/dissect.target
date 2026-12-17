from __future__ import annotations

import io
from typing import TYPE_CHECKING, BinaryIO

from dissect.hypervisor import vhd

from dissect.target.container import Container
from dissect.target.helpers.imagefile import open_image

if TYPE_CHECKING:
    from pathlib import Path


class VhdContainer(Container):
    __type__ = "vhd"

    def __init__(self, fh: BinaryIO | Path, *args, **kwargs):
        f = fh
        if not hasattr(fh, "read"):
            f = open_image(fh)
        self.vhd = vhd.VHD(f)
        self._opened = [] if f is fh else [f]

        super().__init__(fh, self.vhd.size, *args, **kwargs)

    @staticmethod
    def _detect_fh(fh: BinaryIO, original: list | BinaryIO) -> bool:
        try:
            fh.seek(-512, io.SEEK_END)
            return b"conectix" in fh.read(9)
        except OSError:
            return False

    @staticmethod
    def detect_path(path: Path, original: list | BinaryIO) -> bool:
        return path.suffix.lower() == ".vhd"

    def read(self, length: int) -> bytes:
        return self.vhd.read(length)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self.vhd.seek(offset, whence)

    def tell(self) -> int:
        return self.vhd.tell()

    def close(self) -> None:
        for fh in self._opened:
            fh.close()
