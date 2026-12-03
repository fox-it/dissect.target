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

# A thin pool is not a volume by itself, its data is presented through its thin volumes
KNOWN_SKIP_TYPES = ("thin-pool",)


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
        devices: dict[str, list[lvm.LVM2Device]] = {}
        source_disks: dict[str, dict[BinaryIO, None]] = {}

        for vol in volumes:
            if not cls.detect_volume(vol):
                continue

            dev = lvm.LVM2Device(vol)
            if metadata := dev.metadata:
                vg_name = next(key for key, value in metadata.items() if isinstance(value, dict))
                devices.setdefault(vg_name, []).append(dev)

                disks = source_disks.setdefault(vg_name, {})
                for disk in to_list(vol.disk if isinstance(vol, Volume) else vol):
                    disks[disk] = None

        for vg_name, pvs in devices.items():
            try:
                yield cls(
                    [pv.fh for pv in pvs],
                    devices=pvs,
                    disk=list(source_disks[vg_name]),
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
            # When composing a vg-lv name, LVM2 replaces hyphens with double hyphens in the vg and lv names
            # Emulate that here for the volume name
            name = f"{lv.vg.name.replace('-', '--')}-{lv_name.replace('-', '--')}"

            # There is a type for every RAID level and layout, such as raid1 and raid5_ls
            if lv.type not in OPEN_TYPES and not (lv.type or "").startswith("raid"):
                if lv.type not in KNOWN_SKIP_TYPES:
                    log.warning("Skipping LVM logical volume %s: unsupported type %s", name, lv.type)
                continue

            try:
                fh = lv.open()
            except Exception as e:
                log.warning("Unable to open LVM logical volume %s: %s", name, e)
                log.debug("", exc_info=e)
                continue

            yield Volume(fh, num, None, fh.size, None, name, raw=lv, disk=self.disk, vs=self)

            num += 1
