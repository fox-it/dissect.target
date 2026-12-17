from __future__ import annotations

import io
import os
import stat
from collections import OrderedDict
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.stream import AlignedStream

if TYPE_CHECKING:
    from pathlib import Path


class ImageFile(AlignedStream):
    """A disk image file that is read in small blocks, of which the last used ones stay in memory.

    Python sizes the buffer of a file by the block size that the file system advises, which is 1 MiB or more on many
    network shares. Every inode or directory block that is read from an image on such a share then costs 1 MiB, and
    often the same 1 MiB again, because these shares are commonly mounted without a page cache.

    This stream fetches a single block for a lone read, increasingly more for reads that follow each other,
    and passes large reads directly to the file.

    Args:
        fh: The opened file. Its position is not used or changed. Closing this stream closes the file.
    """

    BLOCK = 64 * 1024
    """Size of a block in bytes."""
    KEEP = 512
    """Number of blocks that stay in memory (32 MiB)."""
    AHEAD = 16
    """Maximum number of blocks to fetch at once for small reads (1 MiB)."""

    def __init__(self, fh: BinaryIO):
        self._fh = fh
        self._blocks: OrderedDict[int, bytes] = OrderedDict()
        self._next = -1
        self._ahead = 1
        super().__init__(os.fstat(self._fh.fileno()).st_size, align=self.BLOCK)

    def _read(self, offset: int, length: int) -> bytes:
        if length >= self.AHEAD * self.BLOCK:
            return self._fetch(offset, length)

        first = offset // self.BLOCK
        end = first + length // self.BLOCK

        result = []
        for index in range(first, end):
            if (block := self._blocks.get(index)) is None:
                block = self._load(index, end - index)
            else:
                self._blocks.move_to_end(index)
            result.append(block)
        return b"".join(result)

    def _load(self, index: int, wanted: int) -> bytes:
        """Fetch a block and the ones after it, and return the first."""
        self._ahead = min(self._ahead * 2, self.AHEAD) if index == self._next else 1
        count = max(self._ahead, wanted)
        self._next = index + count

        data = self._fetch(index * self.BLOCK, count * self.BLOCK)
        for i in range(count):
            if block := data[i * self.BLOCK : (i + 1) * self.BLOCK]:
                self._blocks[index + i] = block
                self._blocks.move_to_end(index + i)

        while len(self._blocks) > self.KEEP:
            self._blocks.popitem(last=False)

        return data[: self.BLOCK]

    def _fetch(self, offset: int, length: int) -> bytes:
        """Read from the file itself, until ``length`` bytes or the end of the file."""
        result = []
        while length > 0:
            buf = os.pread(self._fh.fileno(), length, offset)
            if not buf:
                if offset < self.size:
                    # The file got shorter, a block from its old end would now follow the wrong bytes
                    self._blocks.clear()
                break
            result.append(buf)
            offset += len(buf)
            length -= len(buf)
        return b"".join(result)

    def close(self) -> None:
        self._blocks.clear()
        self._fh.close()
        super().close()


def small_reads(fh: BinaryIO) -> BinaryIO:
    """Return an :class:`ImageFile` for a regular file on the local system, or ``fh`` itself for anything else.

    Args:
        fh: The file-like object, as it was opened.
    """
    if (
        hasattr(os, "pread")
        and isinstance(fh, io.BufferedReader)
        and isinstance(fh.raw, io.FileIO)
        and stat.S_ISREG(os.fstat(fh.fileno()).st_mode)
    ):
        return ImageFile(fh)
    return fh


def open_image(path: Path) -> BinaryIO:
    """Open a disk image for reading, with :func:`small_reads`.

    Args:
        path: The path to open.
    """
    return small_reads(path.open("rb"))
