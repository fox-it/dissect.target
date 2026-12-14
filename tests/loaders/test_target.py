from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import LoaderError
from dissect.target.loader import open as loader_open
from dissect.target.loaders.target import TargetLoader
from dissect.target.target import Target

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

STRIPE_SIZE = 4096


def _map(path: Path) -> Target:
    loader = loader_open(path)
    assert isinstance(loader, TargetLoader)

    t = Target()
    loader.map(t)
    return t


def _stripe(data: bytes, num_disks: int) -> list[bytes]:
    """Split ``data`` over ``num_disks`` RAID0 members."""
    chunks = [data[i : i + STRIPE_SIZE] for i in range(0, len(data), STRIPE_SIZE)]
    return [b"".join(chunks[i::num_disks]) for i in range(num_disks)]


@pytest.mark.parametrize(
    ("opener"),
    [
        pytest.param(Target.open, id="target-open"),
        pytest.param(lambda x: next(Target.open_all([x])), id="target-open-all"),
    ],
)
def test_target_open(opener: Callable[[str | Path], Target], tmp_path: Path) -> None:
    """Test that we correctly use ``TargetLoader`` when opening a ``Target``."""
    (tmp_path / "disk.bin").write_bytes(bytes(STRIPE_SIZE))
    path = tmp_path / "machine.target"
    path.write_text(f"disks:\n  - {tmp_path / 'disk.bin'}\n")

    target = opener(path)
    assert isinstance(target._loader, TargetLoader)
    assert target.path == path
    assert len(target.disks) == 1


def test_relative_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that relative disk paths are relative to the target file."""
    (tmp_path / "disk.bin").write_bytes(b"a" * STRIPE_SIZE)
    (tmp_path / "machine.target").write_text("disks:\n  - disk.bin\n")
    (tmp_path / "other").mkdir()
    monkeypatch.chdir(tmp_path / "other")

    t = _map(tmp_path / "machine.target")
    assert [disk.read(STRIPE_SIZE) for disk in t.disks] == [b"a" * STRIPE_SIZE]


def test_split_disk(tmp_path: Path) -> None:
    """Test that a disk can be a list of files."""
    (tmp_path / "disk.001").write_bytes(b"a" * STRIPE_SIZE)
    (tmp_path / "disk.002").write_bytes(b"b" * STRIPE_SIZE)
    (tmp_path / "machine.target").write_text("disks:\n  - [disk.001, disk.002]\n")

    t = _map(tmp_path / "machine.target")
    assert [disk.size for disk in t.disks] == [2 * STRIPE_SIZE]


@pytest.mark.parametrize("num_disks", [2, 3])
@pytest.mark.parametrize("data_offset", [0, 1024 * 1024])
@pytest.mark.parametrize("tail", [[0, 0, 0], [512, 512, 512], [0, 512, 3 * STRIPE_SIZE]])
def test_raid0(num_disks: int, data_offset: int, tail: list[int], tmp_path: Path) -> None:
    """Test that a RAID0 set is opened as a single disk, also if the members are not a whole number of stripes."""
    data = b"".join(i.to_bytes(4, "little") * (STRIPE_SIZE // 4) for i in range(num_disks * 8))
    for i, member in enumerate(_stripe(data, num_disks)):
        (tmp_path / f"disk{i}.bin").write_bytes(b"\xff" * data_offset + member + b"\xee" * tail[i])

    (tmp_path / "machine.target").write_text(
        f"""
        disks:
          - raid:
              level: 0
              stripe_size: {STRIPE_SIZE}
              data_offset: {data_offset}
              disks: [{", ".join(f"disk{i}.bin" for i in range(num_disks))}]
        """
    )

    t = _map(tmp_path / "machine.target")
    assert len(t.disks) == 1
    assert t.disks[0].size == len(data)
    assert t.disks[0].read(len(data)) == data

    t.disks[0].seek(STRIPE_SIZE - 512)
    assert t.disks[0].read(1024) == data[STRIPE_SIZE - 512 : STRIPE_SIZE + 512]


@pytest.mark.parametrize(
    ("raid", "message"),
    [
        ("{level: 5, stripe_size: 4096, disks: [a.bin, b.bin]}", "Unsupported RAID level: 5"),
        ("{level: 0, disks: [a.bin, b.bin]}", "Invalid RAID stripe size: None"),
        ("{level: 0, stripe_size: 0, disks: [a.bin, b.bin]}", "Invalid RAID stripe size: 0"),
        ("{level: 0, stripe_size: 4096, disks: [a.bin]}", "RAID0 needs at least 2 disks"),
        ("{level: 0, stripe_size: 8192, disks: [a.bin, b.bin]}", "smaller than one stripe"),
    ],
)
def test_raid_invalid(raid: str, message: str, tmp_path: Path) -> None:
    """Test that an invalid RAID definition gives a clear error."""
    (tmp_path / "a.bin").write_bytes(bytes(STRIPE_SIZE))
    (tmp_path / "b.bin").write_bytes(bytes(STRIPE_SIZE))
    (tmp_path / "machine.target").write_text(f"disks:\n  - raid: {raid}\n")

    with pytest.raises(LoaderError, match=message):
        _map(tmp_path / "machine.target")
