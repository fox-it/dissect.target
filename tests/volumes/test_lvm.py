from __future__ import annotations

import gzip
from contextlib import ExitStack

import pytest

from dissect.target.containers.raw import RawContainer
from dissect.target.target import Target
from tests._utils import absolute_path

# The LVM2 images in _data/volumes/lvm are written by the LVM2 on-disk format with fixed UUIDs and checked with
# pvck and the lvm tools on loop devices. Every 512-byte sector of an LV starts with "<lv:offset>".
#   lvm-samename-{a,b}: two disks, each with its own volume group called testvg_same (different UUIDs); disk a
#     has root (1 MiB), disk b has root (512 KiB, pattern label "b-root") and home (512 KiB)
#   lvm-mda0-{0,1}: pvcreate --pvmetadatacopies 0 pv0; pvcreate pv1; vgcreate vg pv0 pv1; LVs on_pv0 (pv0),
#     on_pv1 (pv1) and spans (both)


def _lvm_volumes(names: list[str]) -> list[tuple[str, int, bytes]]:
    with ExitStack() as stack:
        t = Target()
        for name in names:
            t.disks.add(RawContainer(stack.enter_context(gzip.open(absolute_path(f"_data/volumes/lvm/{name}.bin.gz")))))
        t.apply()

        result = []
        for vol in t.volumes:
            if vol.vs is not None and vol.vs.__type__ == "lvm":
                vol.seek(0)
                result.append((vol.name, vol.size, vol.read(512).split(b">")[0] + b">"))
        return result


@pytest.mark.parametrize("names", [["lvm-samename-a", "lvm-samename-b"], ["lvm-samename-b", "lvm-samename-a"]])
def test_lvm_same_volume_group_name(names: list[str]) -> None:
    """Test that two different volume groups with the same name are both presented."""
    assert sorted(_lvm_volumes(names)) == [
        ("testvg_same-home", 0x80000, b"<home:0000000000>"),
        ("testvg_same-root", 0x80000, b"<b-root:0000000000>"),
        ("testvg_same-root", 0x100000, b"<root:0000000000>"),
    ]


@pytest.mark.parametrize("names", [["lvm-mda0-0", "lvm-mda0-1"], ["lvm-mda0-1", "lvm-mda0-0"]])
def test_lvm_pv_without_metadata(names: list[str]) -> None:
    """Test that a physical volume without a metadata area is added to its volume group."""
    assert _lvm_volumes(names) == [
        ("testvg_mda0-on_pv0", 0x40000, b"<on_pv0:0000000000>"),
        ("testvg_mda0-on_pv1", 0x40000, b"<on_pv1:0000000000>"),
        ("testvg_mda0-spans", 0x80000, b"<spans:0000000000>"),
    ]
