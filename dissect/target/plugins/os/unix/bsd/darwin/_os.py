from __future__ import annotations

from typing import TYPE_CHECKING

from dissect.cstruct import cstruct

from dissect.target.helpers.logging import get_logger
from dissect.target.plugin import internal
from dissect.target.plugins.os.unix.bsd._os import BsdPlugin

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path
    from typing import BinaryIO

    from dissect.target.filesystem import Filesystem
    from dissect.target.target import Target

log = get_logger(__name__)

# Reference: https://github.com/opensource-apple/cctools/blob/fdb4825f303fd5c0751be524babd32958181b3ed/include/mach-o/fat.h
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

# Reference: https://github.com/opensource-apple/cctools/blob/fdb4825f303fd5c0751be524babd32958181b3ed/include/mach-o/loader.h
macho_def = """
#define LC_UUID     0x1b

struct mach_header_64 {
    uint32      magic;
    uint32      cputype;
    uint32      cpusubtype;
    uint32      filetype;
    uint32      ncmds;
    uint32      sizeofcmds;
    uint32      flags;
    uint32      reserved;
};

struct load_command {
    uint32      cmd;
    uint32      cmdsize;
};
"""

c_macho = cstruct(macho_def)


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

    We use the CPU type instead of the magic (``feedface``, ``feedfacf``), because it contains both the architecture and
    the bitness.

    Universal binaries contain a Mach-O file for each supported architecture. If those have different CPU types, we use
    the one that the machine has run according to its unified log.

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
                    fh.seek(0)
                    return c_macho.mach_header_64(fh).cputype

                archs = c_fat.fat_arch[header.nfat_arch](fh)
                cpu_types = {arch.cputype for arch in archs}
                if len(cpu_types) > 1:
                    cpu_types = {arch.cputype for arch in archs if _in_unified_log(path, fh, arch.offset)}

                if len(cpu_types) == 1:
                    return cpu_types.pop()
        except Exception as e:
            log.warning("Unable to read Mach-O header of %s", path)
            log.debug("", exc_info=e)

    return None


def _in_unified_log(path: Path, fh: BinaryIO, offset: int) -> bool:
    """Return whether the machine has run the Mach-O file at the given offset, according to its unified log.

    The unified log stores the strings of each binary that logged a message in a separate file, for example
    ``/private/var/db/uuidtext/70/1B599305893300AAA0F800476348A4``. The last two parts of that path are the UUID of the
    binary, which is stored in the ``LC_UUID`` load command of its Mach-O file.

    These files only contain the strings and the path of the binary, not its architecture. However, each architecture in
    a universal binary has its own UUID, so the UUID tells us which of them the machine has run.

    If there is no file, the machine can still have run the binary, as not every binary logs messages.

    References:
        - https://github.com/libyal/dtformats/blob/308ce8c38df2eb95a71b6e832b3f9803f0c4b169/documentation/Apple%20Unified%20Logging%20and%20Activity%20Tracing%20formats.asciidoc
    """
    fh.seek(offset)
    for _ in range(c_macho.mach_header_64(fh).ncmds):
        command = c_macho.load_command(fh)
        data = fh.read(command.cmdsize - len(c_macho.load_command))
        if command.cmd == c_macho.LC_UUID:
            uuid = data.hex().upper()
            return path.joinpath("/private/var/db/uuidtext", uuid[:2], uuid[2:]).exists()

    return False
