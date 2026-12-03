from __future__ import annotations

from typing import TYPE_CHECKING, Any

try:
    from ruamel.yaml import YAML
except ImportError:
    raise ImportError("Missing ruamel.yaml dependency")

from dissect.volume.raid.raid import PhysicalDisk, VirtualDisk
from dissect.volume.raid.stream import Level

from dissect.target import container
from dissect.target.containers.raw import RawContainer
from dissect.target.exceptions import LoaderError
from dissect.target.loader import Loader

if TYPE_CHECKING:
    from pathlib import Path

    from dissect.target.target import Target


class TargetLoader(Loader):
    """Load target files.

    A target file is a YAML file that lists the disks of a target. Relative paths are relative to the target file.

    Disks of a hardware RAID0 set can be combined into a single disk, for controllers that don't store the RAID
    configuration on the disks. List them in stripe order, with the sizes in bytes. ``data_offset`` is the start of the
    data on every disk, and is optional::

        disks:
          - disk0.vmdk
          - raid:
              level: 0
              stripe_size: 262144
              data_offset: 0
              disks:
                - disk1.bin
                - disk2.bin
    """

    def __init__(self, path: Path, **kwargs):
        super().__init__(path, **kwargs)
        self.definition = YAML(typ="safe").load(path.open("rb"))

    @staticmethod
    def detect(path: Path) -> bool:
        return path.suffix.lower() == ".target"

    def map(self, target: Target) -> None:
        for disk in self.definition["disks"]:
            if isinstance(disk, dict) and "raid" in disk:
                target.disks.add(self._open_raid(disk["raid"]))
            else:
                target.disks.add(self._open_disk(disk))

    def _open_disk(self, disk: str | list[str]) -> container.Container:
        if isinstance(disk, list):
            return container.open([self.base_path.joinpath(part) for part in disk])
        return container.open(self.base_path.joinpath(disk))

    def _open_raid(self, raid: dict[str, Any]) -> container.Container:
        if (level := raid.get("level")) != Level.RAID0:
            raise LoaderError(f"Unsupported RAID level: {level}")

        stripe_size = raid.get("stripe_size")
        if not isinstance(stripe_size, int) or stripe_size <= 0:
            raise LoaderError(f"Invalid RAID stripe size: {stripe_size}")

        if len(raid.get("disks") or []) < 2:
            raise LoaderError("RAID0 needs at least 2 disks")

        disks = [self._open_disk(disk) for disk in raid["disks"]]
        data_offset = raid.get("data_offset", 0)

        # Hardware controllers use the same number of whole stripes on every disk
        size = (min(disk.size for disk in disks) - data_offset) // stripe_size * stripe_size
        if size <= 0:
            raise LoaderError("RAID0 disks are smaller than one stripe")

        virtual_disk = VirtualDisk(
            name="",
            uuid="",
            size=size * len(disks),
            level=level,
            layout=0,
            stripe_size=stripe_size,
            num_disks=len(disks),
            disk_map={i: (0, PhysicalDisk(disk, data_offset, size)) for i, disk in enumerate(disks)},
        )
        return RawContainer(virtual_disk.open())
