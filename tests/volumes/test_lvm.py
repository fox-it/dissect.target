from __future__ import annotations

import gzip
import io
import logging
from typing import BinaryIO
from unittest.mock import Mock, patch

import pytest

from dissect.target.containers.raw import RawContainer
from dissect.target.target import Target
from dissect.target.volumes.lvm import LvmVolumeSystem
from tests._utils import absolute_path

# The LVM2 images in _data/volumes/lvm are written by the LVM2 on-disk format with fixed UUIDs and checked with
# pvck and the lvm tools on loop devices. Every 512-byte sector of an LV starts with "<lv:offset>".
#   lvm-linear-{0,1}: two 2 MiB PVs, 64 KiB extents; root (pv0), home (pv1) and data (spans both)
#   lvm-snapshot: lvcreate -s -n snap vg/origin; the origin, the hidden COW store "snap" and the snapshot LV
#     "snapshot0" (type snapshot), plus a linear LV "other"


def _open(names: list[str]) -> list[BinaryIO]:
    return [gzip.open(absolute_path(f"_data/volumes/lvm/{name}.bin.gz"), "rb") for name in names]


def _lvm_target(names: list[str]) -> Target:
    t = Target()
    for fh in _open(names):
        t.disks.add(RawContainer(fh))
    t.apply()
    return t


def _lvm_volumes(target: Target) -> dict[str, int]:
    return {vol.name: vol.size for vol in target.volumes if vol.vs is not None and vol.vs.__type__ == "lvm"}


def test_lvm_missing_pv(caplog: pytest.LogCaptureFixture) -> None:
    """Test that the logical volumes on the available physical volumes are presented when one is missing."""
    with caplog.at_level(logging.WARNING, "dissect.target.volumes.lvm"):
        t = _lvm_target(["lvm-linear-0"])

    assert _lvm_volumes(t) == {"testvg_linear-root": 0x60000}

    root = next(vol for vol in t.volumes if vol.name == "testvg_linear-root")
    root.seek(0x5FE00)
    assert root.read(512).startswith(b"<root:000005fe00>")

    for lv in ("home", "data"):
        assert f"Unable to open LVM logical volume testvg_linear-{lv}: Physical volume not found: pv1" in caplog.text


def test_lvm_unsupported_type(caplog: pytest.LogCaptureFixture) -> None:
    """Test that unsupported logical volume types are reported."""
    with caplog.at_level(logging.WARNING, "dissect.target.volumes.lvm"):
        t = _lvm_target(["lvm-snapshot"])

    assert "testvg_snap-origin" in _lvm_volumes(t)
    assert "testvg_snap-snapshot0" not in _lvm_volumes(t)
    assert "Skipping LVM logical volume testvg_snap-snapshot0: unsupported type snapshot" in caplog.text


@pytest.mark.parametrize("lv_type", ["raid0", "raid1", "raid5_ls", "raid6_zr", "raid10"])
def test_lvm_raid_type(lv_type: str) -> None:
    """Test that RAID logical volumes are presented."""
    fh = io.BytesIO(b"raid")
    fh.size = 4
    lv = Mock(type=lv_type, vg=Mock())
    lv.vg.name = "test-vg"
    lv.open.return_value = fh

    with patch("dissect.target.volumes.lvm.lvm.LVM2") as lvm2:
        lvm2.return_value.volume_group.logical_volumes = {"data": lv}
        volumes = LvmVolumeSystem([io.BytesIO()]).volumes

    assert [(volume.name, volume.size) for volume in volumes] == [("test--vg-data", 4)]
    assert volumes[0].read(4) == b"raid"
