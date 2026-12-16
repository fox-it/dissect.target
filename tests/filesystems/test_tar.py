from __future__ import annotations

import io
import stat
import tarfile
from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import IsADirectoryError, NotADirectoryError
from dissect.target.filesystems.tar import TarFilesystem, TarFilesystemEntry

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture


def _mkdir(tf: tarfile.TarFile, name: str) -> None:
    info = tf.tarinfo()
    info.name = name
    info.mode = 0o40777
    info.uid = 0
    info.gid = 0
    info.size = 0
    info.mtime = 3384460800
    info.type = tarfile.DIRTYPE
    info.linkname = ""
    tf.addfile(info)


def _mkfile(tf: tarfile.TarFile, name: str, content: bytes) -> None:
    info = tf.tarinfo()
    info.name = name
    info.mode = 0o100777
    info.uid = 0
    info.gid = 0
    info.size = len(content)
    info.mtime = 3384460800
    info.type = tarfile.REGTYPE
    info.linkname = ""
    tf.addfile(info, io.BytesIO(content))


def _mksym(tf: tarfile.TarFile, name: str, dest: str) -> None:
    info = tf.tarinfo()
    info.name = name
    info.mode = 0o120777
    info.uid = 0
    info.gid = 0
    info.size = 0
    info.mtime = 3384460800
    info.type = tarfile.SYMTYPE
    info.linkname = dest
    tf.addfile(info)


def _create_tar(prefix: str = "", insert_dir: bool = True, tar_sym: bool = False) -> io.BytesIO:
    buf = io.BytesIO()
    tf = tarfile.TarFile(fileobj=buf, mode="w")

    if prefix and insert_dir:
        cur = []
        for p in (prefix.rstrip("/") if prefix != "/" else prefix).split("/"):
            cur.append(p)
            if name := "/".join(cur):
                _mkdir(tf, name)

    _mkfile(tf, f"{prefix}file_1", b"file 1 contents")
    _mkfile(tf, f"{prefix}file_2", b"file 2 contents")

    if insert_dir:
        _mkdir(tf, f"{prefix}dir/")

    for i in range(100):
        _mkfile(tf, f"{prefix}dir/{i}", f"contents {i}".encode())

    if tar_sym:
        _mksym(tf, f"{prefix}sym_1", f"{prefix}file_1")
        _mksym(tf, f"{prefix}sym_2", f"{prefix}dir")

    if insert_dir:
        _mkdir(tf, f"{prefix}LARGE/")

    for i in range(1000):
        _mkfile(tf, f"{prefix}LARGE/{i}", f"CAN. YOU. HEAR. ME. {i}".encode())

    tf.close()
    buf.seek(0)
    return buf


@pytest.fixture
def tar_simple() -> io.BytesIO:
    return _create_tar()


@pytest.fixture
def tar_base() -> io.BytesIO:
    return _create_tar("base/")


@pytest.fixture
def tar_relative() -> io.BytesIO:
    return _create_tar("./", False)


@pytest.fixture
def tar_relative_dir() -> io.BytesIO:
    return _create_tar("./")


@pytest.fixture
def tar_virtual_dir() -> io.BytesIO:
    return _create_tar("", False)


@pytest.fixture
def tar_symlink() -> io.BytesIO:
    return _create_tar("", tar_sym=True)


@pytest.fixture
def tar_absolute() -> io.BytesIO:
    return _create_tar("/", False)


@pytest.fixture
def tar_absolute_base() -> io.BytesIO:
    return _create_tar("/base/", False)


@pytest.fixture
def tar_absolute_base_dir() -> io.BytesIO:
    return _create_tar("/base/")


@pytest.mark.parametrize(
    ("obj", "base"),
    [
        pytest.param("tar_simple", None, id="simple"),
        pytest.param("tar_base", "base/", id="base"),
        pytest.param("tar_relative", None, id="relative"),
        pytest.param("tar_relative_dir", None, id="relative-dir"),
        pytest.param("tar_virtual_dir", None, id="virtual-dir"),
        pytest.param("tar_symlink", None, id="symlink"),
        pytest.param("tar_absolute", None, id="absolute"),
        pytest.param("tar_absolute_base", "/base/", id="absolute-base"),
        pytest.param("tar_absolute_base_dir", "/base/", id="absolute-base-dir"),
    ],
)
def test_tar(obj: str, base: str | None, request: pytest.FixtureRequest) -> None:
    fh = request.getfixturevalue(obj)

    assert TarFilesystem.detect(fh)

    fs = TarFilesystem(fh, base)
    assert isinstance(fs, TarFilesystem)

    assert len(fs.listdir("/")) == (6 if fs.lexists("sym_1") else 4)

    assert fs.get("file_1").open().read() == b"file 1 contents"
    assert fs.get("file_2").open().read() == b"file 2 contents"
    assert len(list(fs.glob("dir/*"))) == 100

    tfile = fs.get("file_1")
    tdir = fs.get("dir")

    assert tfile.is_file()
    assert not tfile.is_dir()
    assert not tfile.is_symlink()

    with pytest.raises(NotADirectoryError):
        tfile.listdir()

    assert tdir.is_dir()
    assert not tdir.is_file()
    assert not tdir.is_symlink()

    with pytest.raises(IsADirectoryError):
        tdir.open()

    file1 = tdir.get("1")
    assert file1.is_file()
    assert not file1.is_dir()
    assert not file1.is_symlink()
    assert file1.open().read() == b"contents 1"

    assert tfile.stat().st_mode == 0o100777

    if isinstance(tdir, TarFilesystemEntry):
        assert tdir.stat().st_mode == 0o40777

    if fs.lexists("sym_1"):
        tsymf = fs.get("sym_1")

        assert tsymf.is_file()
        assert not tsymf.is_file(follow_symlinks=False)
        assert not tsymf.is_dir()
        assert tsymf.is_symlink()

        assert tsymf.lstat().st_mode == 0o120777
        assert tsymf.stat().st_mode == 0o100777
        assert tsymf.stat(follow_symlinks=False) == tsymf.lstat()

        with pytest.raises(NotADirectoryError):
            tsymf.listdir()

        assert tsymf.open().read() == b"file 1 contents"

    if fs.lexists("sym_2"):
        tsymd = fs.get("sym_2")

        assert not tsymd.is_file()
        assert tsymd.is_dir()
        assert not tsymd.is_dir(follow_symlinks=False)
        assert tsymd.is_symlink()

        assert tsymd.lstat().st_mode == 0o120777
        assert tsymd.stat().st_mode == 0o40777
        assert tsymd.stat(follow_symlinks=False) == tsymd.lstat()

        with pytest.raises(IsADirectoryError):
            tsymd.open()

        assert len(list(tsymd.listdir())) == 100


def test_tar_case_sensitivity(tar_simple: io.BytesIO) -> None:
    fs = TarFilesystem(tar_simple)
    with pytest.raises(FileNotFoundError):
        fs.get("FILE_1")

    assert fs.get("LARGE/1").open().read() == b"CAN. YOU. HEAR. ME. 1"

    fs = TarFilesystem(tar_simple, case_sensitive=False)
    assert fs.get("FILE_1").open().read() == b"file 1 contents"
    assert fs.get("large/1").open().read() == b"CAN. YOU. HEAR. ME. 1"


@pytest.mark.parametrize(
    ("obj", "base"),
    [
        pytest.param("tar_simple", None, id="simple"),
        pytest.param("tar_base", "base/", id="base"),
        pytest.param("tar_relative", None, id="relative"),
        pytest.param("tar_relative_dir", None, id="relative-dir"),
        pytest.param("tar_virtual_dir", None, id="virtual-dir"),
        pytest.param("tar_absolute", None, id="absolute"),
        pytest.param("tar_absolute_base", "/base/", id="absolute-base"),
        pytest.param("tar_absolute_base_dir", "/base/", id="absolute-base-virtual-dir"),
    ],
)
@pytest.mark.benchmark
def test_benchmark_tar_filesystem(
    obj: str, base: str | None, request: pytest.FixtureRequest, benchmark: BenchmarkFixture
) -> None:
    fh = request.getfixturevalue(obj)

    def benchy() -> None:
        fs = TarFilesystem(fh, base)
        fs.listdir("/")
        list(fs.scandir("/"))
        fs.get("file_1").open().read()
        fs.get("dir").listdir()
        list(fs.get("dir").scandir())
        fs.get("LARGE").listdir()
        list(fs.get("LARGE").scandir())

    benchmark(benchy)


def test_skip_folder_member_if_previously_mapped() -> None:
    """Test if we skip a directory tar member if the path of said directory is already mapped."""
    buf = io.BytesIO()
    tf = tarfile.TarFile(fileobj=buf, mode="w")
    _mkfile(tf, "folder/file", b"file contents")  # Write the file member first
    _mkdir(tf, "folder")  # Then write the 'empty' directory member
    tf.close()
    buf.seek(0)
    fs = TarFilesystem(buf)

    # Sanity check
    assert list(fs.get("/").iterdir()) == ["folder"]

    # Make sure the /folder/file entry is mapped.
    assert list(fs.get("/folder").iterdir()) == ["file"]

    # Now the other way around, folder is created first and then folder/file

    buf = io.BytesIO()
    tf = tarfile.TarFile(fileobj=buf, mode="w")
    _mkdir(tf, "folder")  # Write the empty folder first
    _mkfile(tf, "folder/file", b"file contents")  # Then write the file member
    tf.close()
    buf.seek(0)
    fs = TarFilesystem(buf)

    # Sanity check
    assert list(fs.get("/").iterdir()) == ["folder"]

    # Make sure the /folder/file entry is mapped.
    assert list(fs.get("/folder").iterdir()) == ["file"]


def _add(tf: tarfile.TarFile, name: str, type: bytes, linkname: str = "") -> None:
    info = tf.tarinfo(name)
    info.type = type
    info.linkname = linkname
    info.mode = 0o644
    tf.addfile(info)


@pytest.fixture
def tar_hard_links() -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        _mkfile(tf, "./base/file", b"file contents")
        _add(tf, "./base/hard", tarfile.LNKTYPE, "./base/file")
        _add(tf, "./base/hard_to_hard", tarfile.LNKTYPE, "./base/hard")
        _add(tf, "./base/hard_missing", tarfile.LNKTYPE, "./base/nope")
        _add(tf, "./base/hard_to_self", tarfile.LNKTYPE, "./base/hard_to_self")
        _mksym(tf, "./base/sym", "hard")
        _add(tf, "./base/hard_to_sym", tarfile.LNKTYPE, "./base/sym")
    buf.seek(0)
    return buf


@pytest.mark.parametrize("base", [None, "base/"])
@pytest.mark.parametrize("name", ["hard", "hard_to_hard", "sym", "hard_to_sym"])
def test_tar_hard_link(name: str, base: str | None, tar_hard_links: io.BytesIO) -> None:
    """Test that a hard link is a file with the size, inode and content of the file it links to."""
    fs = TarFilesystem(tar_hard_links, base)
    prefix = "" if base else "base/"
    original = fs.get(f"{prefix}file")
    entry = fs.get(f"{prefix}{name}")

    assert entry.is_file()
    assert entry.stat().st_size == len(b"file contents")
    assert entry.stat().st_ino == original.stat().st_ino
    assert stat.S_ISREG(entry.stat().st_mode)
    assert entry.open().read() == b"file contents"


def test_tar_hard_link_to_symlink(tar_hard_links: io.BytesIO) -> None:
    """Test that a hard link to a symlink is a symlink."""
    entry = TarFilesystem(tar_hard_links).get("base/hard_to_sym")

    assert entry.is_symlink()
    assert entry.readlink() == "hard"
    assert stat.S_ISLNK(entry.lstat().st_mode)


@pytest.mark.parametrize("name", ["hard_missing", "hard_to_self"])
def test_tar_hard_link_missing_file(name: str, tar_hard_links: io.BytesIO) -> None:
    """Test that a hard link to a file that is not in the archive can be listed, but not opened."""
    entry = TarFilesystem(tar_hard_links).get(f"base/{name}")

    assert entry.lstat().st_size == 0
    with pytest.raises(FileNotFoundError):
        entry.open()


def test_tar_hard_link_updated_file() -> None:
    """Test that a hard link refers to the last version of the file before it in the archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        _mkfile(tf, "file", b"one")
        _add(tf, "hard_one", tarfile.LNKTYPE, "file")
        _mkfile(tf, "file", b"second")
        _add(tf, "hard_two", tarfile.LNKTYPE, "file")
    buf.seek(0)
    fs = TarFilesystem(buf)

    assert fs.get("hard_one").stat().st_size == len(b"one")
    assert fs.get("hard_one").open().read() == b"one"
    assert fs.get("hard_two").stat().st_size == len(b"second")
    assert fs.get("hard_two").open().read() == b"second"
