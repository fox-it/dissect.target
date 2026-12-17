from __future__ import annotations

import io
import os
import random
import shutil
import subprocess
from typing import TYPE_CHECKING

import pytest

from dissect.target import container
from dissect.target.containers.qcow2 import QCow2Container
from dissect.target.filesystem import VirtualFilesystem
from dissect.target.helpers.imagefile import ImageFile
from tests._utils import absolute_path

if TYPE_CHECKING:
    from pathlib import Path


def test_qcow2_container() -> None:
    """Test that QCOW2 containers are properly opened.

    Generated with::

        echo "testdissecteqcow2" > small.txt
        qemu-img convert -f raw -O qcow2 small.txt small.qcow2
    """
    path = absolute_path("_data/containers/qcow2/small.qcow2")

    fh = container.open(path)
    assert isinstance(fh, QCow2Container)
    a = fh.read(20)
    # trailing \x00 are expected. This is the same when using qemu-nbd
    assert a == b"testdissecteqcow2\n\x00\x00"
    assert fh.tell() == 20
    fh.seek(0, whence=io.SEEK_SET)
    assert fh.read(20) == b"testdissecteqcow2\n\x00\x00"
    fh.close()


def test_qcow2_detect_path() -> None:
    """Test that QCOW2 containers are properly opened, when using the extension based matching."""
    vfs = VirtualFilesystem()
    vfs.map_file("small.qcow2", absolute_path("_data/containers/qcow2/small.qcow2"))
    fh = container.open(vfs.path("small.qcow2"))
    assert isinstance(fh, QCow2Container)
    a = fh.read(20)
    # trailing \x00 are expected. This is the same when using qemu-nbd
    assert a == b"testdissecteqcow2\n\x00\x00"
    assert fh.tell() == 20
    fh.seek(0, whence=io.SEEK_SET)
    assert fh.read(20) == b"testdissecteqcow2\n\x00\x00"


@pytest.mark.skipif(not hasattr(os, "pread"), reason="os.pread is not available")
def test_qcow2_small_reads() -> None:
    """Test that a QCOW2 file is read in small blocks, and that its files are closed."""
    path = absolute_path("_data/containers/qcow2/small.qcow2")

    fh = container.open(path)
    image = fh.qcow2.fh
    assert isinstance(image, ImageFile)
    assert fh.qcow2.data_file is image
    assert not fh.qcow2.has_data_file
    fh.close()
    assert image._fh.closed

    with path.open("rb") as raw:
        fh = QCow2Container(raw)
        assert fh.qcow2.fh is raw
        fh.close()
        assert not raw.closed


@pytest.mark.skipif(not hasattr(os, "pread"), reason="os.pread is not available")
@pytest.mark.skipif(shutil.which("qemu-img") is None, reason="qemu-img is not available")
@pytest.mark.parametrize("kind", ["plain", "compressed", "data_file", "raw_backing_file", "qcow2_backing_file"])
def test_qcow2_kinds(kind: str, tmp_path: Path) -> None:
    """Test that every kind of QCOW2 file gives the bytes of the original disk."""
    data = random.Random(1).randbytes(3 * 1024 * 1024) + bytes(1024 * 1024)
    tmp_path.joinpath("disk.raw").write_bytes(data)

    options = {
        "plain": ["convert", "-f", "raw", "-O", "qcow2", "disk.raw", "disk.qcow2"],
        "compressed": ["convert", "-c", "-f", "raw", "-O", "qcow2", "disk.raw", "disk.qcow2"],
        "data_file": ["convert", "-f", "raw", "-O", "qcow2", "-o", "data_file=disk.data", "disk.raw", "disk.qcow2"],
        "raw_backing_file": ["create", "-q", "-f", "qcow2", "-F", "raw", "-b", "disk.raw", "disk.qcow2"],
        "qcow2_backing_file": ["create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "base.qcow2", "disk.qcow2"],
    }[kind]
    base = ["convert", "-f", "raw", "-O", "qcow2", "disk.raw", "base.qcow2"]
    for args in (base, options):
        subprocess.run(["qemu-img", *args], check=True, cwd=tmp_path)

    fh = container.open(tmp_path.joinpath("disk.qcow2"))
    assert isinstance(fh.qcow2.fh, ImageFile)
    assert isinstance(fh.qcow2.data_file, ImageFile)
    assert fh.qcow2.has_data_file == (kind == "data_file")
    assert fh.qcow2.has_backing_file == ("backing_file" in kind)
    assert fh.read(len(data)) == data
    fh.seek(1024 * 1024 + 5)
    assert fh.read(100) == data[1024 * 1024 + 5 : 1024 * 1024 + 105]

    assert len(fh._opened) == (1 if kind in ("plain", "compressed") else 2)
    assert all(isinstance(opened, ImageFile) for opened in fh._opened)
    if kind == "raw_backing_file":
        assert fh.qcow2.backing_file is fh._opened[1]
    if kind == "qcow2_backing_file":
        assert fh.qcow2.backing_file.qcow2.fh is fh._opened[1]
    fh.close()
    assert all(opened._fh.closed for opened in fh._opened)
