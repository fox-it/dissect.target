from __future__ import annotations

from typing import TYPE_CHECKING, Any

try:
    from ruamel.yaml import YAML
except ImportError:
    raise ImportError("Missing ruamel.yaml dependency")

from dissect.volume.raid.stream import Level

from dissect.target import container
from dissect.target.exceptions import LoaderError
from dissect.target.helpers.disks import open_raid0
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
        return open_raid0(disks, stripe_size, raid.get("data_offset", 0))
