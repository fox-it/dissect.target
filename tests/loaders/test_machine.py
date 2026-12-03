from __future__ import annotations

import shutil
import subprocess
from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import LoaderError, TargetError
from dissect.target.loaders.machine import MachineLoader
from dissect.target.target import Target

if TYPE_CHECKING:
    from pathlib import Path

MiB = 1024 * 1024

pytestmark = pytest.mark.skipif(
    not (shutil.which("sfdisk") and shutil.which("mke2fs")), reason="needs sfdisk and mke2fs"
)


def _make_disk(path: Path, hostname: str | None = None, label: str = "gpt", size: int = 48 * MiB) -> bytes:
    """Make a disk with one ext4 partition, with an operating system if it gets a hostname."""
    root = path.parent / f"{path.name}-root"
    for i in range(60):
        directory = root / f"data/dir{i}"
        directory.mkdir(parents=True)
        for j in range(10):
            (directory / f"file{j}").write_text(f"{path.name} {i} {j}\n" * 400)

    if hostname:
        for name in ("etc", "var", "opt", "bin", "usr"):
            (root / name).mkdir()
        (root / "etc/hostname").write_text(f"{hostname}\n")
        (root / "etc/os-release").write_text('ID=debian\nNAME="Debian"\n')

    with path.open("wb") as fh:
        fh.truncate(size)
    # A partition that covers the disk, but for the backup GPT
    sectors = size // 512 - 2048 - 2048
    table = f"label: {label}\nstart=2048, size={sectors}, type={'L' if label == 'gpt' else '83'}\n"
    subprocess.run(["sfdisk", "-q", path], input=table.encode(), check=True, capture_output=True)
    subprocess.run(
        ["mke2fs", "-q", "-F", "-t", "ext4", "-d", root, "-E", "offset=1048576", path, f"{sectors // 2}k"],
        check=True,
        capture_output=True,
    )
    shutil.rmtree(root)
    return path.read_bytes()


def _stripe(data: bytes, num_disks: int, stripe_size: int) -> list[bytes]:
    chunks = [data[i : i + stripe_size] for i in range(0, len(data), stripe_size)]
    return [b"".join(chunks[i::num_disks]) for i in range(num_disks)]


def _open(path: Path) -> Target:
    return Target.open(f"machine://{path}")


def test_not_detected(tmp_path: Path) -> None:
    """Test that a folder of disks is only opened as one machine when asked for."""
    (tmp_path / "disk.img").write_bytes(bytes(512))
    assert not MachineLoader.detect(tmp_path)


def test_single_disk(tmp_path: Path) -> None:
    """Test a machine with one disk, next to files that aren't disks."""
    folder = tmp_path / "machine"
    folder.mkdir()
    _make_disk(folder / "disk.img", "example-host")
    (folder / "notes.txt").write_text("notes")

    t = _open(folder)
    assert isinstance(t._loader, MachineLoader)
    assert len(t.disks) == 1
    assert t.hostname == "example-host"


def test_multiple_disks(tmp_path: Path) -> None:
    """Test that a system disk and a data disk become one machine."""
    folder = tmp_path / "machine"
    folder.mkdir()
    _make_disk(folder / "disk1.img", "example-host")
    _make_disk(folder / "disk2.img", label="dos")

    t = _open(folder)
    assert len(t.disks) == 2
    assert t.hostname == "example-host"


def test_mirror(tmp_path: Path) -> None:
    """Test that only one of two copies is opened."""
    folder = tmp_path / "machine"
    folder.mkdir()
    (folder / "disk2.img").write_bytes(_make_disk(folder / "disk1.img", "example-host"))

    t = _open(folder)
    assert len(t.disks) == 1
    assert t.hostname == "example-host"


def test_copy_of_one_disk(tmp_path: Path) -> None:
    """Test that a copy of one of the disks isn't opened as another disk."""
    folder = tmp_path / "machine"
    folder.mkdir()
    _make_disk(folder / "disk1.img", "example-host")
    (folder / "disk3.img").write_bytes(_make_disk(folder / "disk2.img"))

    with pytest.raises(TargetError) as e:
        _open(folder)
    assert isinstance(e.value.__cause__, LoaderError)
    assert "copies of each other" in str(e.value.__cause__)


@pytest.mark.parametrize(
    ("label", "num_disks", "stripe_size", "data_offset"),
    [
        ("gpt", 2, 64 * 1024, 0),
        ("gpt", 2, 256 * 1024, 0),
        ("gpt", 3, 128 * 1024, 0),
        ("gpt", 2, 256 * 1024, MiB),
        ("dos", 2, 256 * 1024, 0),
        ("dos", 3, 64 * 1024, 0),
    ],
)
def test_raid0(label: str, num_disks: int, stripe_size: int, data_offset: int, tmp_path: Path) -> None:
    """Test that the order, stripe size and data offset of a RAID0 set are found."""
    data = _make_disk(tmp_path / "disk", "example-host", label)
    folder = tmp_path / "machine"
    folder.mkdir()
    for i, member in enumerate(_stripe(data, num_disks, stripe_size)):
        # The last disk of the set comes first
        (folder / f"disk{num_disks - i}.img").write_bytes(bytes(data_offset) + member + bytes(1536))

    t = _open(folder)
    assert len(t.disks) == 1
    assert t.hostname == "example-host"
    t.disks[0].seek(0)
    assert t.disks[0].read(len(data)) == data


def test_two_machines(tmp_path: Path) -> None:
    """Test that disks of two machines aren't merged."""
    folder = tmp_path / "machine"
    folder.mkdir()
    _make_disk(folder / "disk1.img", "example-host")
    _make_disk(folder / "disk2.img", "other-host")

    with pytest.raises(TargetError) as e:
        _open(folder)
    assert isinstance(e.value.__cause__, LoaderError)
    assert "more than one operating system" in str(e.value.__cause__)


def test_incomplete_raid0(tmp_path: Path) -> None:
    """Test that a set with a missing disk is refused, instead of opened as separate disks."""
    folder = tmp_path / "machine"
    folder.mkdir()
    members = _stripe(_make_disk(tmp_path / "disk", "example-host"), 3, 64 * 1024)
    (folder / "disk1.img").write_bytes(members[0])
    (folder / "disk2.img").write_bytes(members[1])

    with pytest.raises(TargetError) as e:
        _open(folder)
    assert isinstance(e.value.__cause__, LoaderError)
    assert "how the disks belong together" in str(e.value.__cause__)
