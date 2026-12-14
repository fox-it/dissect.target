from __future__ import annotations

from unittest.mock import Mock

import pytest
from dissect.btrfs.btrfs import INode, Subvolume
from dissect.btrfs.c_btrfs import c_btrfs
from dissect.util import crc32c

from dissect.target import Target
from dissect.target.exceptions import FileNotFoundError
from dissect.target.filesystems.btrfs import BtrfsFilesystemEntry, BtrfsSubvolumeFilesystem


@pytest.fixture
def btrfs_subvolume() -> BtrfsSubvolumeFilesystem:
    """Use the real subvolume resolver with a small in-memory directory index."""
    subvolume = Subvolume(Mock(sector_size=4096), c_btrfs.BTRFS_FS_TREE_OBJECTID)
    entries = {}
    for parent, name, inum, kind in [
        (256, b"usr", 257, c_btrfs.BTRFS_FT_DIR),
        (257, b"share", 258, c_btrfs.BTRFS_FT_DIR),
        (258, b"report.txt", 259, c_btrfs.BTRFS_FT_REG_FILE),
    ]:
        item = c_btrfs.btrfs_dir_item(
            location=c_btrfs.btrfs_disk_key(objectid=inum, type=c_btrfs.BTRFS_INODE_ITEM_KEY),
            name_len=len(name),
            type=kind,
            name=name,
        )
        name_hash = (crc32c.update(1, name) ^ 0xFFFFFFFF) & 0xFFFFFFFF
        entries[parent, c_btrfs.BTRFS_DIR_ITEM_KEY, name_hash] = (None, item.dumps())
        inode = c_btrfs.btrfs_inode_item(mode=0o40755 if kind == c_btrfs.BTRFS_FT_DIR else 0o100644, nlink=1)
        entries[inum, c_btrfs.BTRFS_INODE_ITEM_KEY] = (None, inode.dumps())

    subvolume.tree = Mock(root_item=Mock(root_dirid=256))
    subvolume.tree.find.side_effect = lambda *key: entries[key]
    fs = Mock(volume=None, sep="/", altsep="", case_sensitive=True)
    fs.btrfs.default_subvolume = subvolume
    return BtrfsSubvolumeFilesystem(fs)


@pytest.mark.parametrize(
    ("parent", "relative", "expected_path", "expected_inum"),
    [
        ("/", "usr", "/usr", 257),
        ("/", "usr/share/report.txt", "/usr/share/report.txt", 259),
        ("/usr", "share", "/usr/share", 258),
        ("/usr", "share/report.txt", "/usr/share/report.txt", 259),
        ("/usr/share", "report.txt", "/usr/share/report.txt", 259),
        ("/usr/share", "", "/usr/share/", 258),
    ],
)
def test_relative_lookup(
    btrfs_subvolume: BtrfsSubvolumeFilesystem, parent: str, relative: str, expected_path: str, expected_inum: int
) -> None:
    entry = btrfs_subvolume.get(parent).get(relative)

    assert entry.path == expected_path
    assert entry.entry.inum == expected_inum


@pytest.mark.parametrize("path", ["/usr", "/usr/share", "/usr/share/report.txt"])
def test_mounted_lookup(btrfs_subvolume: BtrfsSubvolumeFilesystem, path: str) -> None:
    target = Target()
    target.fs.mount("/", btrfs_subvolume)

    entry = target.fs.get(path)
    expected = btrfs_subvolume.get(path)

    assert entry.path == path
    assert entry.entries[0].entry.inum == expected.entry.inum
    assert target.fs.path(path).is_dir() == expected.is_dir()
    assert target.fs.path(path).is_file() == expected.is_file()


def test_missing_child(btrfs_subvolume: BtrfsSubvolumeFilesystem) -> None:
    with pytest.raises(FileNotFoundError):
        btrfs_subvolume.get("/usr").get("missing")

    target = Target()
    target.fs.mount("/", btrfs_subvolume)
    with pytest.raises(FileNotFoundError):
        target.fs.get("/usr/share/missing")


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
