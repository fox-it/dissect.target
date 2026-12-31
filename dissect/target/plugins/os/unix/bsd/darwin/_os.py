from __future__ import annotations

from typing import TYPE_CHECKING

from dissect.cstruct import cstruct

from dissect.target.plugin import internal
from dissect.target.plugins.os.unix.bsd._os import BsdPlugin

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from dissect.target.filesystem import Filesystem
    from dissect.target.target import Target

# Reference: https://github.com/opensource-apple/cctools/blob/master/include/mach-o/fat.h
fat_def = """
#define FAT_MAGIC   0xcafebabe

struct fat_header {
    uint32      magic;
    uint32      nfat_arch;
};

struct fat_arch {
    uint32      cputype;
    uint32      cpusubtype;
    uint32      offset;
    uint32      size;
    uint32      align;
};
"""

c_fat = cstruct(fat_def, endian=">")


class DarwinPlugin(BsdPlugin):
    """Darwin plugin."""

    def __init__(self, target: Target):
        super().__init__(target)

    @classmethod
    def detect(cls, target: Target) -> Filesystem | None:
        for fs in target.filesystems:
            if (fs.exists("/Library") and fs.exists("/Applications")) or fs.exists("/private/var/mobile"):
                return fs
        return None

    @internal
    def misc_user_paths(self) -> Iterator[tuple[str, tuple[str, str] | None]]:
        yield from super().misc_user_paths()

        if (user_path := self.target.fs.path("/Users")).exists():
            yield from ((entry, None) for entry in user_path.iterdir() if entry.is_dir())


def macho_cpu_type(paths: list[str | Path], fs: Filesystem | None = None) -> int | None:
    """Extract the Mach-O CPU type of a target by reading the Mach-O header of the supplied binar(y|ies).

    We could use Macho-O magic headers (``feedface``, ``feedfacf``, ``cafebabe``), but the Mach-O CPU type
    also contains bitness.

    Universal binaries contain a Mach-O file for each supported architecture. Those are only used if all of them have
    the same CPU type (e.g. ``arm64e`` and ``arm64e.x1``), as we can not tell which one the machine uses otherwise.

    Args:
        paths: List of strings or ``Path`` objects.
        fs: Optional filesystem to search the provided paths in. Required if ``paths`` is a list of strings.

    Returns:
        Mach-O CPU type integer.

    References:
        - https://github.com/opensource-apple/cctools/blob/master/include/mach/machine.h
    """
    for path in paths:
        if isinstance(path, str):
            if not fs:
                raise ValueError("Provided string paths but no filesystem!")
            path = fs.path(path)

        if not path.is_file():
            continue

        try:
            with path.open("rb") as fh:
                header = c_fat.fat_header(fh)
                if header.magic != c_fat.FAT_MAGIC:
                    # Not a universal binary, so the second field is the CPU type of the Mach-O header. This is read as
                    # big endian regardless of the endianness of the file, ``MACHINE_MAP_DARWIN`` contains both.
                    return header.nfat_arch

                cpu_types = {arch.cputype for arch in c_fat.fat_arch[header.nfat_arch](fh)}
                if len(cpu_types) == 1:
                    return cpu_types.pop()
        except Exception:
            pass

    return None
