from __future__ import annotations

import gzip

from dissect.target.containers.raw import RawContainer
from dissect.target.target import Target
from tests._utils import absolute_path

# The LVM2 images in _data/volumes/lvm are written by the LVM2 on-disk format with fixed UUIDs and checked with
# pvck and the lvm tools on loop devices. Every 512-byte sector of an LV starts with "<lv:offset>".
#   lvm-thin-pool: a thin pool "data" with hidden data_tmeta (thin_restore), data_tdata and lvol0_pmspare, the thin
#     LVs vm-100-disk-0, snap_vm-100-disk-0_before (thin snapshot) and ext_on_base (external origin "base"), and
#     the linear LVs root and base
#   lvm-snapshot: lvcreate -s -n snap vg/origin; the origin, the hidden COW store "snap" and the snapshot LV
#     "snapshot0" (type snapshot), plus a linear LV "other"


def _lvm_volumes(name: str) -> list[str]:
    with gzip.open(absolute_path(f"_data/volumes/lvm/{name}.bin.gz"), "rb") as fh:
        t = Target()
        t.disks.add(RawContainer(fh))
        t.apply()
        return [vol.name for vol in t.volumes if vol.vs is not None and vol.vs.__type__ == "lvm"]


def test_lvm_hidden_thin_pool() -> None:
    """Test that the hidden data, metadata and spare LVs of a thin pool are not presented as volumes."""
    assert _lvm_volumes("lvm-thin-pool") == [
        "testvg_thin-root",
        "testvg_thin-vm--100--disk--0",
        "testvg_thin-snap_vm--100--disk--0_before",
        "testvg_thin-ext_on_base",
        "testvg_thin-base",
    ]


def test_lvm_hidden_snapshot_store() -> None:
    """Test that the exception store of a snapshot is not presented as a volume under the snapshot's name."""
    assert _lvm_volumes("lvm-snapshot") == ["testvg_snap-origin", "testvg_snap-other"]
