from __future__ import annotations

import re
from typing import TYPE_CHECKING

from dissect.target import container
from dissect.target.containers.raw import RawContainer
from dissect.target.exceptions import LoaderError
from dissect.target.helpers.disks import combine_disks
from dissect.target.loader import Loader

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from dissect.target.target import Target

RAW_SUFFIXES = (".bin", ".dd", ".img", ".raw", ".001")
EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"


class MachineLoader(Loader):
    """Load a folder with disk images as one machine.

    The disk images can be in the folder itself, or each in their own subfolder. Use ``machine://path/to/folder``,
    because the disk images in a folder are separate targets by default.
    """

    @staticmethod
    def detect(path: Path) -> bool:
        return False

    def map(self, target: Target) -> None:
        paths, disks = [], []
        for path in self._find_images():
            disk = container.open(path)
            # Anything can be opened as a raw disk
            if not isinstance(disk, RawContainer) or path.suffix.lower() in RAW_SUFFIXES:
                paths.append(path)
                disks.append(disk)

        if not disks:
            raise LoaderError(f"No disk images found in {self.path}")

        machine = combine_disks(disks)
        if len(machine) > 1 and sum(map(_has_os, paths)) > 1:
            raise LoaderError("The disks have more than one operating system, so they can be separate machines")

        for disk in machine:
            target.disks.add(disk)

    def _find_images(self) -> Iterator[Path]:
        entries = sorted(self.absolute_path.iterdir())
        if not (files := [path for path in entries if path.is_file() and _is_first_file(path)]):
            files = [path for entry in entries if entry.is_dir() for path in sorted(entry.iterdir()) if path.is_file()]
            files = [path for path in files if _is_first_file(path)]
        yield from files


def _is_first_file(path: Path) -> bool:
    """Return whether this is not a later part of an image that consists of multiple files."""
    if re.fullmatch(r"\.\d{3}", path.suffix):
        return path.suffix == ".001"

    with path.open("rb") as fh:
        return path.suffix.lower() == ".e01" or fh.read(8) != EWF_MAGIC


def _has_os(path: Path) -> bool:
    from dissect.target.target import Target

    try:
        return Target.open_raw(path).os != "default"
    except Exception:
        return False
