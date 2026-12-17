from __future__ import annotations

import gzip
import io
import os
import random
from pathlib import Path

import pytest

from dissect.target.filesystem import VirtualFilesystem
from dissect.target.helpers import imagefile
from dissect.target.helpers.imagefile import ImageFile, open_image, small_reads

BLOCK = ImageFile.BLOCK
MiB = 1024 * 1024

pytestmark = pytest.mark.skipif(not hasattr(os, "pread"), reason="os.pread is not available")


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int]]:
    """Every ``(offset, length)`` that is requested from a file."""
    seen = []
    pread = os.pread

    def counting(fd: int, length: int, offset: int) -> bytes:
        seen.append((offset, length))
        return pread(fd, length, offset)

    monkeypatch.setattr(imagefile.os, "pread", counting)
    return seen


def make_file(tmp_path: Path, size: int) -> tuple[Path, bytes]:
    data = random.Random(size).randbytes(size)
    path = tmp_path / "disk.img"
    path.write_bytes(data)
    return path, data


@pytest.mark.parametrize("size", [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 3 * MiB + 777])
def test_content(size: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that any read returns the bytes of the file, also when blocks are dropped from memory."""
    monkeypatch.setattr(ImageFile, "KEEP", 20)
    path, data = make_file(tmp_path, size)

    with open_image(path) as fh:
        assert isinstance(fh, ImageFile)
        assert fh.size == size
        assert fh.read() == data

        rng = random.Random(1)
        for _ in range(2000):
            offset = rng.randrange(size + 10)
            length = rng.choice([1, 256, 4096, BLOCK, BLOCK + 1, 5 * BLOCK, 2 * MiB])
            fh.seek(offset)
            assert fh.read(length) == data[offset : offset + length]


def test_lone_read(tmp_path: Path, reads: list[tuple[int, int]]) -> None:
    """Test that a small read fetches one block, and the same block only once."""
    path, data = make_file(tmp_path, 8 * MiB)

    with open_image(path) as fh:
        for offset in (5 * MiB + 100, 1 * MiB, 5 * MiB + 4096, 1 * MiB + 256):
            fh.seek(offset)
            assert fh.read(256) == data[offset : offset + 256]

    assert reads == [(5 * MiB, BLOCK), (1 * MiB, BLOCK)]


def test_sequential_read(tmp_path: Path, reads: list[tuple[int, int]]) -> None:
    """Test that small reads that follow each other fetch more at a time."""
    path, data = make_file(tmp_path, 16 * MiB)

    with open_image(path) as fh:
        assert b"".join(iter(lambda: fh.read(4096), b"")) == data

    assert len(reads) < 24
    assert max(length for _, length in reads) == 1 * MiB
    # The last request runs past the end of the file
    assert sum(length for _, length in reads) < 18 * MiB


def test_large_read(tmp_path: Path, reads: list[tuple[int, int]]) -> None:
    """Test that a large read is a single request and does not push out the blocks in memory."""
    path, data = make_file(tmp_path, 40 * MiB)

    with open_image(path) as fh:
        assert fh.read(10) == data[:10]
        fh.seek(2 * MiB)
        assert fh.read(34 * MiB) == data[2 * MiB : 36 * MiB]
        fh.seek(20)
        assert fh.read(10) == data[20:30]

    assert reads == [(0, BLOCK), (2 * MiB, 34 * MiB)]


def test_memory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that the number of blocks in memory is bounded, and that closing releases them."""
    monkeypatch.setattr(ImageFile, "KEEP", 20)
    path, _ = make_file(tmp_path, 8 * MiB)

    fh = open_image(path)
    while fh.read(4096):
        assert len(fh._blocks) <= 20

    fh.close()
    assert not fh._blocks
    assert fh._fh.closed


def test_last_used_blocks_stay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reads: list[tuple[int, int]]) -> None:
    """Test that the block that was not used for the longest time is dropped first."""
    monkeypatch.setattr(ImageFile, "KEEP", 3)
    path, _ = make_file(tmp_path, 2 * MiB)

    with open_image(path) as fh:
        for block in (0, 10, 20, 0, 30, 0, 20, 30, 10):
            fh.seek(block * BLOCK)
            fh.read(1)

    assert [offset // BLOCK for offset, _ in reads] == [0, 10, 20, 30, 10]


def test_short_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that a request that returns less than asked for is continued."""
    path, data = make_file(tmp_path, 3 * MiB)
    pread = os.pread
    monkeypatch.setattr(imagefile.os, "pread", lambda fd, length, offset: pread(fd, min(length, 50000), offset))

    with open_image(path) as fh:
        assert fh.read() == data
        fh.seek(MiB + 5)
        assert fh.read(BLOCK) == data[MiB + 5 : MiB + 5 + BLOCK]


def test_file_got_shorter(tmp_path: Path) -> None:
    """Test that bytes are never returned for another offset when the file got shorter."""
    size = 5 * BLOCK + 100
    path, data = make_file(tmp_path, size)

    with open_image(path) as fh:
        fh.seek(5 * BLOCK)
        assert fh.read(50) == data[5 * BLOCK : 5 * BLOCK + 50]
        os.truncate(path, 4 * BLOCK + 10)
        fh.seek(4 * BLOCK)
        assert fh.read(2 * BLOCK) == data[4 * BLOCK : 4 * BLOCK + 10]


def test_other_file_objects(tmp_path: Path) -> None:
    """Test that only a regular file on the local system is wrapped."""
    path, _ = make_file(tmp_path, BLOCK)

    buf = io.BytesIO(b"test")
    assert small_reads(buf) is buf

    buffered = io.BufferedReader(buf)
    assert small_reads(buffered) is buffered

    with path.open("rb", buffering=0) as fh:
        assert small_reads(fh) is fh

    with Path(os.devnull).open("rb") as fh:
        assert small_reads(fh) is fh


def test_path_in_target(tmp_path: Path) -> None:
    """Test that a path inside another target can be opened."""
    path = tmp_path / "disk.img.gz"
    path.write_bytes(gzip.compress(b"test" * 1000))
    vfs = VirtualFilesystem()
    vfs.map_file("disk.img", path, compression="gzip")

    with open_image(vfs.path("disk.img")) as fh:
        assert not isinstance(fh, ImageFile)
        assert fh.read() == b"test" * 1000


def test_no_pread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that a platform without ``os.pread`` opens the file as usual."""
    path, data = make_file(tmp_path, BLOCK)
    monkeypatch.delattr(imagefile.os, "pread")

    with open_image(path) as fh:
        assert not isinstance(fh, ImageFile)
        assert fh.read() == data
