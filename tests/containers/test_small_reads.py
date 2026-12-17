from __future__ import annotations

import os
import random
import shutil
import subprocess
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from dissect.target import container
from dissect.target.containers.vhd import VhdContainer
from dissect.target.containers.vhdx import VhdxContainer
from dissect.target.containers.vmdk import VmdkContainer
from dissect.target.helpers.imagefile import ImageFile

if TYPE_CHECKING:
    from pathlib import Path

MiB = 1024 * 1024

pytestmark = pytest.mark.skipif(not hasattr(os, "pread"), reason="os.pread is not available")
needs_qemu = pytest.mark.skipif(shutil.which("qemu-img") is None, reason="qemu-img is not available")


def qemu_img(path: Path, *args) -> None:
    subprocess.run(["qemu-img", *args], check=True, cwd=path, stdout=subprocess.DEVNULL)


@pytest.fixture
def data(tmp_path: Path) -> bytes:
    buf = random.Random(1).randbytes(3 * MiB) + bytes(13 * MiB)
    tmp_path.joinpath("disk.raw").write_bytes(buf)
    return buf


def check(fh: container.Container, data: bytes, files: int) -> None:
    assert fh.read(len(data)) == data
    for offset in (0, 700, MiB + 5, 3 * MiB - 10, 9 * MiB):
        fh.seek(offset)
        assert fh.read(5000) == data[offset : offset + 5000]

    assert len(fh._opened) == files
    assert all(isinstance(opened, ImageFile) for opened in fh._opened)
    assert any(opened._blocks for opened in fh._opened)
    fh.close()
    assert all(opened._fh.closed for opened in fh._opened)


@needs_qemu
@pytest.mark.parametrize(
    ("name", "options", "cls"),
    [
        ("disk.vmdk", ["-O", "vmdk"], VmdkContainer),
        ("disk.vmdk", ["-O", "vmdk", "-o", "subformat=monolithicFlat"], VmdkContainer),
        ("disk.vmdk", ["-O", "vmdk", "-o", "subformat=streamOptimized"], VmdkContainer),
        ("disk.vmdk", ["-O", "vmdk", "-o", "subformat=twoGbMaxExtentSparse"], VmdkContainer),
        ("disk.vhd", ["-O", "vpc", "-o", "force_size=on"], VhdContainer),
        ("disk.vhd", ["-O", "vpc", "-o", "subformat=fixed,force_size=on"], VhdContainer),
        ("disk.vhdx", ["-O", "vhdx"], VhdxContainer),
        ("disk.vhdx", ["-O", "vhdx", "-o", "subformat=fixed"], VhdxContainer),
    ],
)
def test_path(name: str, options: list[str], cls: type[container.Container], tmp_path: Path, data: bytes) -> None:
    """Test that the files of a virtual disk are read in small blocks, give the same bytes and are closed."""
    qemu_img(tmp_path, "convert", "-f", "raw", *options, "disk.raw", name)

    fh = container.open(tmp_path / name)
    assert isinstance(fh, cls)
    check(fh, data, 1)


@needs_qemu
def test_vmdk_parent(tmp_path: Path, data: bytes) -> None:
    """Test that the parent of a VMDK snapshot is read in small blocks too."""
    qemu_img(tmp_path, "convert", "-f", "raw", "-O", "vmdk", "disk.raw", "base.vmdk")
    qemu_img(tmp_path, "create", "-f", "vmdk", "-F", "vmdk", "-b", "base.vmdk", "disk.vmdk")

    fh = container.open(tmp_path / "disk.vmdk")
    assert fh.vmdk.disks[0].parent.disks[0].fh is fh._opened[1]
    check(fh, data, 2)


@needs_qemu
def test_vmdk_list(tmp_path: Path, data: bytes) -> None:
    """Test a list of a path and a file object, of which only the first is ours to close."""
    for name in ("a.vmdk", "b.vmdk"):
        qemu_img(tmp_path, "convert", "-f", "raw", "-O", "vmdk", "disk.raw", name)

    with tmp_path.joinpath("b.vmdk").open("rb") as given:
        fh = VmdkContainer([tmp_path / "a.vmdk", given])
        assert fh.vmdk.disks[1].fh is given
        check(fh, data + data, 1)
        assert not given.closed


def test_vhdx_parent(tmp_path: Path) -> None:
    """Test that every parent of a differencing VHDX is read in small blocks."""
    path = tmp_path / "disk.vhdx"
    path.write_bytes(b"test")

    base = SimpleNamespace(fh=path.open("rb"), parent=None)
    middle = SimpleNamespace(fh=path.open("rb"), parent=base)
    disk = SimpleNamespace(fh=path.open("rb"), parent=middle, size=4)

    with patch("dissect.target.containers.vhdx.vhdx.VHDX", return_value=disk):
        fh = VhdxContainer(path)

    assert fh._opened == [disk.fh, middle.fh, base.fh]
    assert all(isinstance(opened, ImageFile) for opened in fh._opened)
    fh.close()
    assert all(opened._fh.closed for opened in fh._opened)


@needs_qemu
@pytest.mark.parametrize(("kind", "cls"), [("vmdk", VmdkContainer), ("vpc", VhdContainer), ("vhdx", VhdxContainer)])
def test_file_object(kind: str, cls: type[container.Container], tmp_path: Path, data: bytes) -> None:
    """Test that a file object is used as it is given, and stays open."""
    qemu_img(tmp_path, "convert", "-f", "raw", "-O", kind, "disk.raw", "disk")

    with tmp_path.joinpath("disk").open("rb") as given:
        fh = cls(given)
        assert fh.read(3 * MiB) == data[: 3 * MiB]
        assert not fh._opened
        fh.close()
        assert not given.closed
