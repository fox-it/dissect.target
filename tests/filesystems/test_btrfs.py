from __future__ import annotations

from unittest.mock import Mock

import pytest
from dissect.btrfs import btrfs
from dissect.btrfs.btrfs import INode
from dissect.btrfs.c_btrfs import c_btrfs

from dissect.target.exceptions import FileNotFoundError
from dissect.target.filesystems.btrfs import BtrfsFilesystemEntry, BtrfsSubvolumeFilesystem


@pytest.mark.parametrize(
    ("sector_size", "filesize", "expected_blocks"),
    [
        (0x1000, 0x343, 0x8),
        (0x1000, 0x1000, 0x8),
        (0x1000, 0x1001, 0x10),
    ],
    ids=["lower", "equal", "greater"],
)
def test_stat_information_file_blocksize(sector_size: int, filesize: int, expected_blocks: int) -> None:
    entry = INode(Mock(), 42)
    entry.btrfs = Mock(sector_size=sector_size)
    timestamp = c_btrfs.btrfs_timespec()
    entry.inode = c_btrfs.btrfs_inode_item(
        mode=0o777,
        nlink=0,
        uid=1000,
        gid=1000,
        size=filesize,
        atime=timestamp,
        ctime=timestamp,
        otime=timestamp,
        mtime=timestamp,
    )

    fs_entry = BtrfsFilesystemEntry(Mock(sep="/"), "some/path", entry)

    stat_info = fs_entry.lstat()

    assert stat_info.st_mode == 0o777
    assert stat_info.st_ino == 42
    assert stat_info.st_dev == 0
    assert stat_info.st_nlink == 0
    assert stat_info.st_uid == 1000
    assert stat_info.st_gid == 1000
    assert stat_info.st_size == filesize

    assert stat_info.st_atime == 0.0
    assert stat_info.st_atime_ns == 0
    assert stat_info.st_mtime == 0.0
    assert stat_info.st_mtime_ns == 0
    assert stat_info.st_ctime == 0.0
    assert stat_info.st_ctime_ns == 0
    assert stat_info.st_birthtime_ns == 0
    assert stat_info.st_birthtime_ns == 0

    assert stat_info.st_blksize == sector_size
    assert stat_info.st_blocks == expected_blocks


def test_stat_directory() -> None:
    """Using btrfs stat information as a base."""
    entry = INode(Mock(), 42, type=c_btrfs.BTRFS_FT_DIR)
    entry.btrfs = Mock(sector_size=0x1000)
    timestamp = c_btrfs.btrfs_timespec()
    entry.inode = c_btrfs.btrfs_inode_item(
        mode=0o777,
        nlink=0,
        uid=1000,
        gid=1000,
        size=0x1000,
        atime=timestamp,
        ctime=timestamp,
        otime=timestamp,
        mtime=timestamp,
    )

    fs_entry = BtrfsFilesystemEntry(Mock(sep="/"), "some/path", entry)

    stat_info = fs_entry.lstat()

    assert stat_info.st_blocks == 0


class _FakeSubvolume:
    """A subvolume of nested directories, which resolves paths relative to the given node."""

    def __init__(self, tree: dict):
        self.root = tree

    def get(self, path: str, node: dict | None = None) -> dict:
        node = self.root if node is None else node
        for part in path.split("/"):
            if not part:
                continue
            if part not in node:
                raise btrfs.FileNotFoundError(part)
            node = node[part]
        return node


def test_entry_get_nested_path() -> None:
    """Resolving a nested path from an entry looks it up relative to that entry."""
    tree = {"usr": {"bin": {"ls": {}}}}
    fs = Mock(sep="/", subvolume=_FakeSubvolume(tree))
    fs._get_node = lambda path, node=None: BtrfsSubvolumeFilesystem._get_node(fs, path, node)

    root = BtrfsFilesystemEntry(fs, "/", tree)

    usr = root.get("usr")
    assert usr.path == "/usr"
    assert usr.entry is tree["usr"]

    # A lookup from a child entry resolves a single level
    bin_entry = usr.get("bin")
    assert bin_entry.path == "/usr/bin"
    assert bin_entry.entry is tree["usr"]["bin"]

    # A lookup of multiple levels at once resolves as well
    ls_entry = root.get("usr/bin/ls")
    assert ls_entry.path == "/usr/bin/ls"
    assert ls_entry.entry is tree["usr"]["bin"]["ls"]

    with pytest.raises(FileNotFoundError):
        usr.get("lib")
