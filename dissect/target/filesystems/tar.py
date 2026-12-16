from __future__ import annotations

import stat
import tarfile as tf
from functools import cached_property
from typing import TYPE_CHECKING, BinaryIO
from weakref import WeakKeyDictionary

from dissect.util.stream import BufferedStream

from dissect.target.exceptions import (
    FileNotFoundError,
    FilesystemError,
    IsADirectoryError,
    NotASymlinkError,
)
from dissect.target.filesystem import (
    Filesystem,
    VirtualDirectory,
    VirtualFile,
    VirtualFilesystem,
)
from dissect.target.helpers import fsutil
from dissect.target.helpers.logging import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.target.filesystem import (
        FilesystemEntry,
        VirtualDirEntry,
    )


log = get_logger(__name__)

_LINK_TARGETS: WeakKeyDictionary[tf.TarFile, dict[tf.TarInfo, tf.TarInfo]] = WeakKeyDictionary()


def _link_targets(tar: tf.TarFile) -> dict[tf.TarInfo, tf.TarInfo]:
    """Return the member that each hard link in the tar file refers to.

    A hard link has no data of its own. It refers to the last member with that name before it in the archive.
    """
    if (targets := _LINK_TARGETS.get(tar)) is None:
        targets = {}
        members = {}
        for member in tar.getmembers():
            if member.islnk() and (target := members.get(fsutil.normpath(member.linkname).strip("/"))):
                targets[member] = target
            members[fsutil.normpath(member.name).strip("/")] = targets.get(member, member)
        _LINK_TARGETS[tar] = targets

    return targets


class TarFilesystem(Filesystem):
    """Filesystem implementation for tar files."""

    __type__ = "tar"

    def __init__(
        self,
        fh: BinaryIO,
        base: str | None = None,
        *,
        tarinfo: tf.TarInfo | None = None,
        tarfile: tf.TarFile | None = None,
        **kwargs,
    ):
        super().__init__(fh, **kwargs)

        if tarfile:
            self.tar = tarfile
        else:
            fh.seek(0)
            self.tar = tf.open(mode="r", fileobj=fh, tarinfo=tarinfo)  # noqa: SIM115

        self.base = base or ""

        self._fs = VirtualFilesystem(sep=self.sep, altsep=self.altsep, case_sensitive=self.case_sensitive)

        for member in self.tar.getmembers():
            mname = member.name.removeprefix("./")
            if not mname.startswith(self.base) or mname == ".":
                continue

            rel_name = fsutil.normpath(mname.removeprefix(self.base), sep=self.sep).strip("/")

            entry_cls = TarFilesystemDirectoryEntry if member.isdir() else TarFilesystemEntry
            file_entry = entry_cls(self, rel_name, member)

            try:
                self._fs.map_file_entry(rel_name, file_entry)
            except KeyError as e:
                log.debug("Skipping directory member %r in tar as %r is already mapped: %s", member, file_entry.path, e)

    @staticmethod
    def _detect(fh: BinaryIO) -> bool:
        """Detect a tar file on a given file-like object."""
        fh = fsutil.open_decompress(fileobj=fh)

        fh.seek(257)
        return fh.read(8) in (tf.GNU_MAGIC, tf.POSIX_MAGIC)

    def get(self, path: str, relentry: FilesystemEntry | None = None) -> FilesystemEntry:
        """Returns a TarFilesystemEntry object corresponding to the given path."""
        return self._fs.get(path, relentry=relentry)


class TarFilesystemEntry(VirtualFile):
    @cached_property
    def _data_entry(self) -> tf.TarInfo:
        """The member with the data of this entry, which is another member if this entry is a hard link."""
        if self.entry.type != tf.LNKTYPE:
            return self.entry
        return _link_targets(self.fs.tar).get(self.entry, self.entry)

    def open(self) -> BinaryIO:
        """Returns file handle (file-like object)."""
        if self.is_dir():
            raise IsADirectoryError(self.path)

        try:
            f = self.fs.tar.extractfile(self._data_entry)
            if hasattr(f, "raw"):
                f.size = f.raw.size
            return BufferedStream(f, size=f.size)
        except Exception:
            raise FileNotFoundError

    def scandir(self) -> Iterator[VirtualDirEntry]:
        if self.is_dir():
            return self._resolve().scandir()
        return super().scandir()

    def is_dir(self, follow_symlinks: bool = True) -> bool:
        """Return whether this entry is a directory."""
        try:
            return self._resolve(follow_symlinks=follow_symlinks).entry.isdir()
        except FilesystemError:
            return False

    def is_file(self, follow_symlinks: bool = True) -> bool:
        """Return whether this entry is a file."""
        try:
            entry = self._resolve(follow_symlinks=follow_symlinks)
            return isinstance(entry, TarFilesystemEntry) and entry._data_entry.isfile()
        except FilesystemError:
            return False

    def is_symlink(self) -> bool:
        """Return whether this entry is a link."""
        return self._data_entry.issym()

    def readlink(self) -> str:
        """Read the link if this entry is a symlink. Returns a string."""
        if not self.is_symlink():
            raise NotASymlinkError
        return self._data_entry.linkname

    def readlink_ext(self) -> FilesystemEntry:
        """Read the link if this entry is a symlink. Returns a filesystem entry."""
        # Can't use the one in VirtualFile as it overrides the FilesystemEntry
        return fsutil.resolve_link(self.fs, self.readlink(), self.path, sep=self.fs.sep)

    def stat(self, follow_symlinks: bool = True) -> fsutil.stat_result:
        """Return the stat information of this entry."""
        return self._resolve(follow_symlinks=follow_symlinks).lstat()

    def lstat(self) -> fsutil.stat_result:
        """Return the stat information of the given path, without resolving links."""
        # mode, ino, dev, nlink, uid, gid, size, atime, mtime, ctime
        return fsutil.stat_result(
            [
                (stat.S_IFLNK if self.is_symlink() else stat.S_IFREG) | self.entry.mode,
                self._data_entry.offset,
                id(self.fs),
                0,
                self.entry.uid,
                self.entry.gid,
                self._data_entry.size,
                0,
                self.entry.mtime,
                0,
            ]
        )


class TarFilesystemDirectoryEntry(VirtualDirectory):
    def __init__(self, fs: TarFilesystem, path: str, entry: tf.TarInfo):
        super().__init__(fs, path)
        self.entry = entry

    def stat(self, follow_symlinks: bool = True) -> fsutil.stat_result:
        """Return the stat information of this entry."""
        return self.lstat()

    def lstat(self) -> fsutil.stat_result:
        """Return the stat information of the given path, without resolving links."""
        # mode, ino, dev, nlink, uid, gid, size, atime, mtime, ctime
        return fsutil.stat_result(
            [
                stat.S_IFDIR | self.entry.mode,
                self.entry.offset,
                id(self.fs),
                1,
                self.entry.uid,
                self.entry.gid,
                self.entry.size,
                0,
                self.entry.mtime,
                0,
            ]
        )
