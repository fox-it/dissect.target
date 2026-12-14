from __future__ import annotations

from typing import TYPE_CHECKING, BinaryIO

from dissect.volume import lvm

from dissect.target.helpers.logging import get_logger
from dissect.target.helpers.utils import to_list
from dissect.target.volume import LogicalVolumeSystem, Volume

if TYPE_CHECKING:
    from collections.abc import Iterator

    from typing_extensions import Self


log = get_logger(__name__)

OPEN_TYPES = (
    "linear",
    "striped",
    "mirror",
    "thin",
)

KNOWN_SKIP_TYPES = (
    "snapshot",
    "thin-pool",
)


class LvmVolumeSystem(LogicalVolumeSystem):
    __type__ = "lvm"

    def __init__(
        self,
        fh: BinaryIO | list[BinaryIO],
        *args,
        devices: list[lvm.LVM2Device] | None = None,
        **kwargs,
    ):
        self.lvm = lvm.LVM2(devices if devices is not None else fh)
        super().__init__(fh, *args, **kwargs)

    @classmethod
    def open_all(cls, volumes: list[BinaryIO]) -> Iterator[Self]:
        # Physical volumes are grouped by the UUID of their volume group, as volume group names don't have to be
        # unique (e.g. disks of cloned systems)
        devices: dict[str, list[lvm.LVM2Device]] = {}
        source_disks: dict[str, dict[BinaryIO, None]] = {}
        pv_ids: dict[str, set[str]] = {}
        # Physical volumes without metadata, e.g. created with --pvmetadatacopies 0
        without_metadata: list[tuple[lvm.LVM2Device, BinaryIO]] = []

        def add(vg_id: str, dev: lvm.LVM2Device, vol: BinaryIO) -> None:
            devices.setdefault(vg_id, []).append(dev)
            disks = source_disks.setdefault(vg_id, {})
            for disk in to_list(vol.disk if isinstance(vol, Volume) else vol):
                disks[disk] = None

        for vol in volumes:
            if not cls.detect_volume(vol):
                continue

            dev = lvm.LVM2Device(vol)
            if not (metadata := dev.metadata):
                without_metadata.append((dev, vol))
                continue

            vg_name, vg = next((key, value) for key, value in metadata.items() if isinstance(value, dict))
            vg_id = vg.get("id", vg_name)
            pv_ids.setdefault(vg_id, set()).update(
                pv["id"].replace("-", "") for pv in vg.get("physical_volumes", {}).values() if "id" in pv
            )
            add(vg_id, dev, vol)

        # A physical volume without metadata belongs to the volume group whose metadata lists it
        for dev, vol in without_metadata:
            if vg_id := next((vg_id for vg_id, ids in pv_ids.items() if dev.id in ids), None):
                add(vg_id, dev, vol)

        for vg_id, pvs in devices.items():
            try:
                yield cls(
                    [pv.fh for pv in pvs],
                    devices=pvs,
                    disk=list(source_disks[vg_id]),
                )
            except Exception:  # noqa: PERF203
                continue

    @staticmethod
    def _detect(fh: BinaryIO) -> bool:
        vols = [fh] if not isinstance(fh, list) else fh
        return any(LvmVolumeSystem.detect_volume(vol) for vol in vols)

    @staticmethod
    def _detect_volume(fh: BinaryIO) -> bool:
        buf = fh.read(4096)
        return b"LABELONE" in buf

    def _volumes(self) -> Iterator[Volume]:
        num = 1

        for lv_name, lv in self.lvm.volume_group.logical_volumes.items():
            if lv.type not in OPEN_TYPES:
                if lv.type not in KNOWN_SKIP_TYPES:
                    log.debug("Skipping unsupported LVM logical volume type: %s (%s)", lv.type, lv)
                continue

            # When composing a vg-lv name, LVM2 replaces hyphens with double hyphens in the vg and lv names
            # Emulate that here for the volume name
            name = f"{lv.vg.name.replace('-', '--')}-{lv_name.replace('-', '--')}"

            fh = lv.open()
            yield Volume(fh, num, None, fh.size, None, name, raw=lv, disk=self.disk, vs=self)

            num += 1
