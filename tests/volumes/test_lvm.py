from __future__ import annotations

import gzip
from typing import TYPE_CHECKING, BinaryIO
from unittest.mock import patch

from dissect.target.containers.raw import RawContainer
from dissect.target.target import Target
from dissect.target.volumes.lvm import LvmVolumeSystem
from tests._utils import absolute_path

if TYPE_CHECKING:
    import pytest


# The LVM2 images in _data/volumes/lvm are written by the LVM2 on-disk format with fixed UUIDs and checked with
# pvck and the lvm tools on loop devices. Every 512-byte sector of an LV starts with "<lv:offset>".
#   lvm-linear-{0,1}: two 2 MiB PVs, 64 KiB extents; root (pv0), home (pv1) and data (spans both)
#   lvm-orphan: a PV after pvcreate only (label and an empty metadata area)


def _open(names: list[str]) -> list[BinaryIO]:
    return [gzip.open(absolute_path(f"_data/volumes/lvm/{name}.bin.gz"), "rb") for name in names]


def _lvm_volumes(target: Target) -> dict[str, int]:
    return {vol.name: vol.size for vol in target.volumes if vol.vs is not None and vol.vs.__type__ == "lvm"}


def test_lvm_orphan_pv() -> None:
    """Test that a physical volume without a volume group does not stop the other volumes from loading."""
    for names in (["lvm-orphan", "lvm-linear-0", "lvm-linear-1"], ["lvm-linear-0", "lvm-linear-1", "lvm-orphan"]):
        t = Target()
        for fh in _open(names):
            t.disks.add(RawContainer(fh))
        t.apply()

        assert _lvm_volumes(t) == {
            "testvg_linear-root": 0x60000,
            "testvg_linear-home": 0x40000,
            "testvg_linear-data": 0x80000,
        }


def test_lvm_volume_group_error_logged(caplog: pytest.LogCaptureFixture) -> None:
    """Test that a volume group that can't be opened is logged instead of silently skipped."""
    fhs = _open(["lvm-linear-0", "lvm-linear-1"])

    with patch("dissect.target.volumes.lvm.lvm.LVM2", side_effect=KeyError("stripe_count")):
        assert list(LvmVolumeSystem.open_all(fhs)) == []

    assert "Unable to open LVM2 volume group testvg_linear: 'stripe_count'" in caplog.text
