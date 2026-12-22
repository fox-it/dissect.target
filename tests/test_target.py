from __future__ import annotations

import io
import logging
import platform
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar
from unittest.mock import MagicMock, Mock, PropertyMock, call, patch

import pytest

from dissect.target import loader
from dissect.target.containers.raw import RawContainer
from dissect.target.exceptions import ContainerError, FilesystemError, TargetError
from dissect.target.filesystem import VirtualFilesystem
from dissect.target.filesystems.dir import DirectoryFilesystem
from dissect.target.helpers.fsutil import TargetPath
from dissect.target.helpers.record import ChildTargetRecord
from dissect.target.loaders.dir import DirLoader
from dissect.target.loaders.raw import RawLoader
from dissect.target.loaders.vbox import VBoxLoader
from dissect.target.target import Event, Target, TargetLogAdapter, _format_chain, log
from tests._utils import absolute_path

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from logging import Logger

    from dissect.target.target import DiskCollection


class ErrorCounter(TargetLogAdapter):
    errors = 0

    def error(*args, **kwargs) -> None:
        ErrorCounter.errors += 1


@pytest.mark.parametrize(
    ("topo", "entry_point", "expected_result", "expected_errors"),
    [
        # Base cases:
        # Scenario 0:  Can we still load a single target that's not a dir?
        (
            [
                "/raw.tst",
            ],
            "/raw.tst",
            "[TestLoader('/raw.tst')]",
            0,
        ),
        # Scenario 0b: Make sure we still get so see errors if a target fails to load
        # (1 error + 1 exception no load)
        (
            [
                "/raw.vbox",
            ],
            "/raw.vbox",
            "[]",
            2,
        ),
        # Scenario 0c: Attempting to load a dir with nothing of interest yield an error
        # (1 exception no load)
        (
            [
                "/dir/garbage",
            ],
            "/dir",
            "[]",
            1,
        ),
        # Dir cases:
        # Scenario 1:  Dir is loadable target (simple)
        (
            [
                "/dir/etc",
                "/dir/var",
            ],
            "/dir",
            "[DirLoader('/dir')]",
            0,
        ),
        # Scenario 2: dir contains multiple loadable targets
        (
            [
                "/dir/raw.img",
                "/dir/raw2.tst",
            ],
            "/dir",
            "[RawLoader('/dir/raw.img'), TestLoader('/dir/raw2.tst')]",
            0,
        ),
        # Scenario 2b: dir contains multiple loadable targets and some garbage
        # (it will wrap the garbage in a RawLoader to try)
        (
            [
                "/dir/raw.img",
                "/dir/raw2.tst",
                "/dir/info.txt",
            ],
            "/dir",
            "[RawLoader('/dir/raw.img'), TestLoader('/dir/raw2.tst'), RawLoader('/dir/info.txt')]",
            0,
        ),
        # Scenario 3: dir contains 1 loadable dir as well as 2 loadable targets
        (
            [
                "/dir/unix/etc",
                "/dir/unix/var",
                "/dir/raw.img",
                "/dir/raw2.tst",
            ],
            "/dir",
            "[DirLoader('/dir/unix'), RawLoader('/dir/raw.img'), TestLoader('/dir/raw2.tst')]",
            0,
        ),
        # Scenario 3b: dir contains 2 loadable dirs as well as 2 loadable targets
        (
            [
                "/dir/unix/etc",
                "/dir/unix/var",
                "/dir/win/c:",
                "/dir/win/c:/windows/system32",
                "/dir/raw.img",
                "/dir/raw2.tst",
            ],
            "/dir",
            "[DirLoader('/dir/unix'), DirLoader('/dir/win'), RawLoader('/dir/raw.img'), TestLoader('/dir/raw2.tst')]",
            0,
        ),
        # Scenario 4: dir is a loadable dir but contains other files including loadable targets
        (
            [
                "/dir/etc",
                "/dir/var",
                "/dir/raw.img",
                "/dir/info.txt",
            ],
            "/dir",
            "[DirLoader('/dir')]",
            0,
        ),
        # Scenario 4b: Windows variant
        (
            [
                "/dir/c:",
                "/dir/c:/windows/system32",
                "/dir/raw.img",
                "/dir/info.txt",
            ],
            "/dir",
            "[DirLoader('/dir')]",
            0,
        ),
        # Scenario 5: Hypothetical Dirloader with selection
        (
            [
                "/dir/select.txt",  # selects 1 and 3
                "/dir/raw1.img",
                "/dir/raw2.img",
                "/dir/raw3.img",
            ],
            "/dir",
            "[SelectLdr('/dir/raw1.img'), SelectLdr('/dir/raw3.img')]",
            0,
        ),
    ],
)
@patch("dissect.target.target.get_target_logger", new=lambda t: ErrorCounter(log, {"target": t}))
def test_target_open_dirs(topo: list[str], entry_point: str, expected_result: str, expected_errors: int) -> None:
    # TestLoader to mix Raw Targets with Test Targets without depending on
    # specific implementations.
    class TestLoader(RawLoader):
        @staticmethod
        def detect(path: Path) -> bool:
            return str(path).endswith(".tst")

        def map(self, target: Target) -> None:
            target.disks.add(RawContainer(io.BytesIO(b"\x00")))

    class SelectLdr(DirLoader):
        @staticmethod
        def detect(path: Path) -> bool:
            return path.is_dir() and path.joinpath("select.txt").exists()

        @staticmethod
        def find_all(path: Path, **kwargs) -> Iterator[Path]:
            return [path.joinpath("/dir/raw1.img"), path.joinpath("/dir/raw3.img")]

        def map(self, target: Target) -> None:
            target.disks.add(RawContainer(io.BytesIO(b"\x00")))

    def make_vfs(topo: dict) -> dict:
        vfs = VirtualFilesystem()
        for entry in topo:
            if entry.find(".") > -1:
                vfs.map_file_fh(entry, io.BytesIO(b"\x00"))
            else:
                vfs.makedirs(entry)
        return vfs

    def dirtest(vfs: dict, selector: str) -> list:
        ErrorCounter.errors = 0
        try:
            return [x._loader for x in Target.open_all([vfs.path(selector)])]
        except Exception:
            ErrorCounter.errors += 1
            return []

    with patch.object(loader, "LOADERS", [VBoxLoader, TestLoader, SelectLdr]):
        assert str(dirtest(make_vfs(topo), entry_point)) == expected_result

        assert ErrorCounter.errors == expected_errors


@pytest.fixture
def mocked_win_volumes_fs() -> Iterator[tuple[Mock, Mock, Mock]]:
    mock_bad_volume = Mock(name="bad-volume-Z")
    mock_bad_volume.fs = None
    mock_bad_volume.drive_letter = "Z"

    mock_good_volume = Mock(name="good-volume-W")
    mock_good_volume.fs = None
    mock_good_volume.drive_letter = "W"

    mock_good_fs = Mock(name="good-fs")
    mock_good_fs.__type__ = "mock"
    mock_good_fs.iter_subfs.return_value = []

    def mock_filesystem_open(volume: Mock) -> Mock:
        if volume == mock_good_volume:
            return mock_good_fs
        raise FilesystemError("Not supported")

    def get_mock_drive_volumes(log: Logger) -> list[tuple[Mock, bool, Mock, int]]:
        # drive_volume, is_windrive, disk, disk_num
        return [
            (mock_good_volume, False, Mock(), 1),
            (mock_bad_volume, False, Mock(), 2),
        ]

    def mock_disk_apply(self: DiskCollection) -> None:
        if len(self.target.disks) > 0:
            self.target.volumes.add(mock_good_volume)
            self.target.volumes.add(mock_bad_volume)

    with (
        patch("dissect.target.loaders.local._get_os_name") as mock_os_name,
        patch("dissect.target.filesystem.open", new=mock_filesystem_open),
        patch("dissect.target.plugin.os_plugins") as mock_os_plugins,
        patch("dissect.target.target.DiskCollection.apply", new=mock_disk_apply),
        patch("dissect.target.loaders.local._get_windows_drive_volumes", new=get_mock_drive_volumes),
    ):
        mock_os_plugins.return_value = []
        mock_os_name.return_value = "windows"

        yield (mock_good_volume, mock_bad_volume, mock_good_fs)


@pytest.fixture
def mocked_lin_volumes_fs() -> Iterator[tuple[Mock, Mock, Mock]]:
    mock_bad_volume = Mock(name="bad-volume")
    mock_bad_volume.fs = None

    mock_good_volume = Mock(name="good-volume")
    mock_good_volume.fs = None

    mock_good_fs = Mock(name="good-fs")

    def mock_filesystem_open(volume: Mock) -> Mock:
        if volume == mock_good_volume:
            return mock_good_fs
        raise FilesystemError("Not supported")

    def mock_disk_apply(self: DiskCollection) -> None:
        if len(self.target.disks) > 0:
            self.target.volumes.add(mock_good_volume)
            self.target.volumes.add(mock_bad_volume)

    with (
        patch("dissect.target.loaders.local._get_os_name") as mock_os_name,
        patch("dissect.target.filesystem.open", new=mock_filesystem_open),
        patch("dissect.target.plugin.os_plugins") as mock_os_plugins,
        patch("dissect.target.target.DiskCollection.apply", new=mock_disk_apply),
    ):
        mock_os_plugins.return_value = []
        mock_os_name.return_value = "linux"

        yield (mock_good_volume, mock_bad_volume, mock_good_fs)


def test_target_win_force_dirfs(mocked_win_volumes_fs: tuple[Mock, Mock, Mock]) -> None:
    mock_good_volume, mock_bad_volume, _ = mocked_win_volumes_fs

    query = {"force-directory-fs": 1}
    target_query = urllib.parse.urlencode(query)
    force_dirfs_path = f"local?{target_query}"
    target = Target.open(force_dirfs_path)

    assert "force-directory-fs" in target.path_query

    # original volumes are attached
    assert len(target.volumes) == 2

    # FSs from both volumes, bad and good, are mounted + 2 mounts by DefaultOSPlugin
    assert set(target.fs.mounts.keys()) == {
        mock_bad_volume.drive_letter,
        mock_good_volume.drive_letter,
        "fs0",
        "fs1",
    }

    # both volumes should be mounted as DirectoryFilesystem
    assert isinstance(target.fs.mounts[mock_good_volume.drive_letter], DirectoryFilesystem)
    assert isinstance(target.fs.mounts[mock_bad_volume.drive_letter], DirectoryFilesystem)


def test_target_win_fallback_dirfs(mocked_win_volumes_fs: tuple[Mock, Mock, Mock]) -> None:
    mock_good_volume, mock_bad_volume, mock_good_fs = mocked_win_volumes_fs

    query = {"fallback-to-directory-fs": 1}
    target_query = urllib.parse.urlencode(query)
    fallback_dirfs_path = f"local?{target_query}"
    target = Target.open(fallback_dirfs_path)

    assert "fallback-to-directory-fs" in target.path_query

    # both volumes are present
    assert len(target.volumes) == 2

    # FSs from both volumes, bad and good, are mounted + 2 mounts by DefaultOSPlugin
    assert set(target.fs.mounts.keys()) == {
        mock_bad_volume.drive_letter,
        mock_good_volume.drive_letter,
        "fs0",
        "fs1",
    }

    # One volume is mounted as DirectoryFilesystem, another as original mock_good_fs
    assert target.fs.mounts[mock_good_volume.drive_letter] == mock_good_fs
    assert isinstance(target.fs.mounts[mock_bad_volume.drive_letter], DirectoryFilesystem)


def test_target_force_dirfs_linux(mocked_lin_volumes_fs: tuple[Mock, Mock, Mock]) -> None:
    query = {"force-directory-fs": 1}
    target_query = urllib.parse.urlencode(query)
    force_dirfs_path = f"local?{target_query}"
    target = Target.open(force_dirfs_path)

    assert "force-directory-fs" in target.path_query

    # no original volumes should be attached
    assert len(target.volumes) == 0

    assert len(target.fs.mounts) == 1
    assert target.fs.mounts.get("/")
    assert isinstance(target.fs.mounts["/"], DirectoryFilesystem)


def test_target_fallback_dirfs_linux(mocked_lin_volumes_fs: tuple[Mock, Mock, Mock]) -> None:
    query = {"fallback-to-directory-fs": 1}
    target_query = urllib.parse.urlencode(query)
    fallback_dirfs_path = f"local?{target_query}"
    target = Target.open(fallback_dirfs_path)

    assert "fallback-to-directory-fs" in target.path_query

    # no volumes should be attached, since no disks were attached
    # see comment in LocalLoader.map() for more info
    assert len(target.volumes) == 0

    assert len(target.fs.mounts) == 1
    assert target.fs.mounts.get("/")
    assert isinstance(target.fs.mounts["/"], DirectoryFilesystem)


def test_target__generic_name_no_path_no_os() -> None:
    target_bare = Target()

    assert target_bare._generic_name == "Unknown"


def test_target__generic_name_no_path_with_os() -> None:
    target_bare = Target()
    target_bare.os = "test"

    assert target_bare._generic_name == "Unknown-test"


def test_target__generic_name_with_path(target_bare: Target) -> None:
    assert target_bare._generic_name == target_bare.path.name


def test_target_name_no_hostname() -> None:
    test_name = "test-target"

    with patch("dissect.target.target.Target._generic_name", PropertyMock(return_value=test_name)):
        target_bare = Target()
        target_bare.hostname = None

        assert target_bare.name == test_name


def test_target_name_hostname_raises() -> None:
    test_name = "test-target"

    with (
        patch("dissect.target.target.Target._generic_name", PropertyMock(return_value=test_name)),
        patch("dissect.target.target.Target.hostname", PropertyMock(side_effect=Exception("ERROR")), create=True),
    ):
        target_bare = Target()

        assert target_bare.name == test_name


def test_target_name_set() -> None:
    test_name = "test-target"
    target_bare = Target()
    target_bare._name = test_name

    assert target_bare.name == test_name


def test_target_name_target_applied() -> None:
    test_name = "test-target"

    with patch("dissect.target.target.Target._generic_name", PropertyMock(return_value=test_name)):
        target_bare = Target()
        target_bare.hostname = None
        target_bare._applied = True

        assert target_bare.name == test_name
        assert target_bare._name == test_name


def test_target_set_event_callback() -> None:
    mock_callback1 = MagicMock()
    mock_callback2 = MagicMock()

    class MockTarget(Target):
        event_callbacks: ClassVar = defaultdict(set)

    MockTarget.set_event_callback(event_type=None, event_callback=mock_callback1)
    MockTarget.set_event_callback(event_type=None, event_callback=mock_callback2)
    MockTarget.set_event_callback(event_type=Event.FUNC_EXEC, event_callback=mock_callback1)
    MockTarget.set_event_callback(event_type=Event.FUNC_EXEC, event_callback=mock_callback2)

    assert hasattr(MockTarget, "event_callbacks")

    event_callbacks = MockTarget.event_callbacks

    assert None in event_callbacks
    assert Event.FUNC_EXEC in event_callbacks

    assert len(event_callbacks[None]) == 2
    assert len(event_callbacks[Event.FUNC_EXEC]) == 2

    assert mock_callback1 in event_callbacks[None]
    assert mock_callback2 in event_callbacks[None]
    assert mock_callback1 in event_callbacks[Event.FUNC_EXEC]
    assert mock_callback2 in event_callbacks[Event.FUNC_EXEC]


def test_target_send_event() -> None:
    mock_callback1 = MagicMock()
    mock_callback2 = MagicMock()

    class MockTarget(Target):
        event_callbacks: ClassVar = defaultdict(set)

    MockTarget.set_event_callback(event_type=None, event_callback=mock_callback1)
    MockTarget.set_event_callback(event_type=Event.FUNC_EXEC, event_callback=mock_callback2)

    target_bare = MockTarget()
    target_bare.send_event(None, test="None")
    target_bare.send_event(Event.FUNC_EXEC, test="FUNC_EXEC")

    calls = [
        call(target_bare, None, test="None"),
        call(target_bare, Event.FUNC_EXEC, test="FUNC_EXEC"),
    ]
    mock_callback1.assert_has_calls(calls)
    mock_callback2.assert_called_once_with(target_bare, Event.FUNC_EXEC, test="FUNC_EXEC")


def test_empty_vs(target_bare: Target) -> None:
    mock_disk = MagicMock()
    mock_disk.vs = None

    mock_volume_system = MagicMock()
    mock_volume_system.volumes = []

    target_bare.disks.add(mock_disk)

    with patch("dissect.target.volume.open") as volume_open:
        volume_open.return_value = mock_volume_system

        target_bare.disks.apply()

        assert len(target_bare.volumes) == 1
        assert target_bare.volumes[0].disk == [mock_disk]
        assert target_bare.volumes[0].offset == 0


def test_nested_vs(target_bare: Target) -> None:
    mock_base_volume = MagicMock()
    mock_base_volume.offset = 0
    mock_base_volume.vs = None
    mock_base_volume.fs = None
    target_bare.volumes.add(mock_base_volume)

    mock_volume = MagicMock()
    mock_volume.offset = 0
    mock_volume.vs.__type__ = "disk"
    mock_volume.fs = None

    mock_volume_system = MagicMock()
    mock_volume_system.volumes = [mock_volume]

    with patch("dissect.target.volume.open") as volume_open, patch("dissect.target.filesystem.open") as filesystem_open:
        volume_open.return_value = mock_volume_system

        target_bare.volumes.apply()
        filesystem_open.assert_has_calls([call(mock_base_volume), call(mock_volume)])
        assert len(target_bare.volumes) == 2
        assert len(target_bare.filesystems) == 2


def test_vs_offset_0(target_bare: Target) -> None:
    mock_disk = MagicMock()
    mock_disk.vs = None
    target_bare.disks.add(mock_disk)

    mock_volume = MagicMock()
    mock_volume.offset = 0
    mock_volume.vs.__type__ = "disk"
    mock_volume.fs = None

    mock_volume_system = MagicMock()
    mock_volume_system.volumes = [mock_volume]

    with patch("dissect.target.volume.open") as volume_open, patch("dissect.target.filesystem.open") as filesystem_open:
        volume_open.return_value = mock_volume_system

        target_bare.disks.apply()
        volume_open.assert_called_once_with(mock_disk)
        assert len(target_bare.volumes) == 1

        target_bare.volumes.apply()
        # volume.open must still only be called once
        volume_open.assert_called_once_with(mock_disk)
        filesystem_open.assert_called_once_with(mock_volume)
        assert len(target_bare.volumes) == 1
        assert len(target_bare.filesystems) == 1


def test_empty_volume_log(target_bare: Target, caplog: pytest.LogCaptureFixture) -> None:
    """Test whether we correctly log an undetectable filesystem warning."""
    mock_volume = MagicMock()
    mock_volume.fs = None
    mock_volume.read = Mock(side_effect=lambda size: b"\x00" * size)

    target_bare.volumes.add(mock_volume)

    with caplog.at_level(logging.DEBUG, target_bare.log.name):
        target_bare.volumes.apply()

    assert "Skipping empty volume" in caplog.text
    assert "Can't identify filesystem" not in caplog.text

    # Now test that we do log a warning if the volume is not empty
    mock_volume.read = Mock(side_effect=lambda size: b"\x01" * size)

    caplog.clear()
    with caplog.at_level(logging.DEBUG, target_bare.log.name):
        target_bare.volumes.apply()

    assert "Skipping empty volume" not in caplog.text
    assert "Can't identify filesystem" in caplog.text


@pytest.mark.parametrize("nr_of_fs", [1, 2])
def test_fs_mount_others(target_unix: Target, nr_of_fs: int) -> None:
    for _ in range(nr_of_fs):
        fs = Mock()
        fs.__type__ = "mock"
        target_unix.filesystems.add(fs)

    target_unix._mount_others()

    for idx in range(nr_of_fs):
        assert f"/$fs$/fs{idx}" in target_unix.fs.mounts
        assert target_unix.fs.path(f"$fs$/fs{idx}").exists()

    assert not target_unix.fs.path(f"$fs$/fs{nr_of_fs}").exists()


@pytest.mark.parametrize("nr_of_fs", [1, 2])
def test_fs_mount_already_there(target_unix: Target, nr_of_fs: int) -> None:
    for idx in range(nr_of_fs):
        fs = Mock()
        fs.__type__ = "mock"
        target_unix.filesystems.add(fs)
        target_unix._mount_others()

        assert f"/$fs$/fs{idx}" in target_unix.fs.mounts
        assert target_unix.fs.path(f"$fs$/fs{idx}").exists()


def test_children_on_invalid_target(caplog: pytest.LogCaptureFixture, tmp_path: Path) -> None:
    """Test that we don't attempt to load child targets on an invalid target."""
    p = tmp_path.joinpath("empty-dir")
    p.mkdir()

    mock_loader = Mock()
    mock_loader.find_all.return_value = [None]
    mock_loader.return_value = None

    with patch.object(loader, "find_loader", return_value=mock_loader):
        try:
            list(Target.open_all([p], include_children=True))
        except Exception:
            pass

    assert "Failed to load child target from None" not in caplog.text


@pytest.mark.parametrize(
    ("opener"),
    [
        pytest.param(Target.open, id="target-open"),
        pytest.param(lambda x: next(Target.open_all([x])), id="target-open-all"),
    ],
)
def test_open_uri(opener: Callable[[str | Path], Target]) -> None:
    """Test that we can open a URI with a custom scheme."""

    class MockLoader(loader.Loader):
        def __init__(self, path: Path, parsed_path: urllib.parse.ParseResult | None = None):
            super().__init__(path, parsed_path=parsed_path, resolve=False)

        def map(self, target: Target) -> None:
            target.filesystems.add(VirtualFilesystem())

    with patch.dict(loader.LOADERS_BY_SCHEME, {"mock": MockLoader}):
        path = "mock://user:password@example.com:1337/path/to/resource?query=1&other=2"
        target = opener(path)

        assert target.path == Path("example.com:1337/path/to/resource")
        assert target.path_query == {"query": "1", "other": "2"}
        assert isinstance(target._loader, MockLoader)
        assert target._loader.parsed_path
        assert target._loader.parsed_path.scheme == "mock"
        assert target._loader.parsed_path.netloc == "user:password@example.com:1337"
        assert target._loader.parsed_path.path == "/path/to/resource"
        assert target._loader.parsed_path.query == "query=1&other=2"


@pytest.mark.parametrize(
    ("opener"),
    [
        pytest.param(Target.open, id="target-open"),
        pytest.param(lambda x: next(Target.open_all([x])), id="target-open-all"),
    ],
)
@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test")
def test_open_uri_path(opener: Callable[[str | Path], Target], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "mock:").mkdir()
    (tmp_path / "mock:" / "file").write_bytes(b"I'm a hard drive!")

    monkeypatch.chdir(tmp_path)

    # If we pass in a Path object, we should not parse it as a URI
    target = opener(Path("mock:/file"))
    assert target.path == Path("mock:/file")
    assert isinstance(target._loader, RawLoader)
    assert target._loader.path == Path("mock:/file")
    assert target._loader.parsed_path is None

    # If we pass it in as a string and we have no loader for it, it should still be treated as a local path
    target = opener("mock:/file")
    assert target.path == Path("mock:/file")
    assert isinstance(target._loader, RawLoader)
    assert target._loader.path == Path("mock:/file")
    assert target._loader.parsed_path is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param("", Path(), id="str-empty"),
        # Empty path with query, could be the filename
        pytest.param("?query=1", Path("?query=1"), id="str-empty-query"),
        pytest.param("who-am-i?", Path("who-am-i?"), id="str-question-mark"),
        # Normal relative file paths
        pytest.param("Test", Path("Test"), id="str-relative"),
        pytest.param("/Test", Path("/Test"), id="str-absolute"),
        pytest.param("./Test", Path("./Test"), id="str-explicit-relative"),
        # Windows drive letter path
        pytest.param("C:\\Test", Path("C:\\Test"), id="str-drive-letter"),
        # The "local" path is a special case because we use it for the local loader, but it should behave the same
        pytest.param("local", Path("local"), id="str-local"),
        # local path with query, still should be treated the same for consistency
        pytest.param("local?query=1&other=2", Path("local?query=1&other=2"), id="str-local-query"),
        # Normal absolute paths
        pytest.param("/path/to/Test", Path("/path/to/Test"), id="str-absolute-directory"),
        pytest.param(
            "/path/to/Test?query=1&other=2", Path("/path/to/Test?query=1&other=2"), id="str-absolute-directory-query"
        ),
        pytest.param("C:\\path\\to\\Test", Path("C:\\path\\to\\Test"), id="str-drive-letter-directory"),
        pytest.param("\\\\UNC\\share\\path\\to\\Test", Path("\\\\UNC\\share\\path\\to\\Test"), id="str-unc"),
        # URI paths is where we start to see differences
        pytest.param("uri://Example.com/path/to/Test", Path("Example.com/path/to/Test"), id="str-uri"),
        pytest.param(
            "uri://wing@SafeComputer.com:1337/path/to/Test",
            Path("SafeComputer.com:1337/path/to/Test"),
            id="str-uri-user",
        ),
        pytest.param(
            "uri://user:password@Example.com:6969/path/to/Test",
            Path("Example.com:6969/path/to/Test"),
            id="str-uri-user-password",
        ),
        pytest.param(
            "uri://Example.com/path/to/Test?query=1&other=2", Path("Example.com/path/to/Test"), id="str-uri-query"
        ),
        # Path objects should behave the same as strings, except that the type should be preserved
        pytest.param(Path(), Path(), id="path-empty"),
        pytest.param(Path("?query=1"), Path("?query=1"), id="path-empty-query"),
        pytest.param(Path("who-am-i?"), Path("who-am-i?"), id="path-question-mark"),
        pytest.param(Path("Test"), Path("Test"), id="path-relative"),
        pytest.param(Path("/Test"), Path("/Test"), id="path-absolute"),
        pytest.param(Path("./Test"), Path("./Test"), id="path-explicit-relative"),
        pytest.param(Path("C:\\Test"), Path("C:\\Test"), id="path-drive-letter"),
        pytest.param(Path("local"), Path("local"), id="path-local"),
        pytest.param(Path("local?query=1&other=2"), Path("local?query=1&other=2"), id="path-local-query"),
        pytest.param(Path("\\\\UNC\\share\\path\\to\\Test"), Path("\\\\UNC\\share\\path\\to\\Test"), id="path-unc"),
        pytest.param(TargetPath(VirtualFilesystem(), ""), TargetPath(VirtualFilesystem(), ""), id="path-custom-empty"),
        pytest.param(
            TargetPath(VirtualFilesystem(), "Custom"),
            TargetPath(VirtualFilesystem(), "Custom"),
            id="path-custom-simple",
        ),
        pytest.param(
            TargetPath(VirtualFilesystem(), "/sub/Custom"),
            TargetPath(VirtualFilesystem(), "/sub/Custom"),
            id="path-custom-directory",
        ),
    ],
)
def test_expected_path(path: str | Path, expected: Path) -> None:
    """Test that ``target.path`` has the expected value for a given path."""
    target = Target(path)

    assert target.path == expected
    if isinstance(path, Path):
        assert type(target.path) is type(expected)


def test_exception_invalid_path() -> None:
    """Test if we throw small and neat error messages and not long stack traces when giving invalid path(s)."""
    with pytest.raises(
        TargetError,
        match=r"Failed to initiate RawLoader for target [/\\]path[/\\]to[/\\]invalid.img: Provided target path does not exist",  # noqa: E501
    ):
        Target.open("/path/to/invalid.img")

    with pytest.raises(
        TargetError,
        match=r"Failed to find loader for [/\\]path[/\\]to[/\\]invalid.img: path does not exist",
    ):
        next(Target.open_all("/path/to/invalid.img"))

    with pytest.raises(
        TargetError,
        match=r"Failed to load any of the targets: \['smb://invalid'\]",
    ):
        next(Target.open_all("smb://invalid"))

    # If a loader was found but crashed, and the given path does exist, throw a sensible error message.
    with (  # noqa: PT012
        pytest.raises(
            TargetError,
            match=r"Failed to load any of the targets:",
        ),
        patch("dissect.target.loaders.tar.TarLoader.map") as map,
    ):
        map.side_effect = Exception
        next(Target.open_all(str(absolute_path("_data/loaders/tar/test-archive.tar"))))


def test_format_chain() -> None:
    """Test that an exception and its causes are formatted as a single line, outermost first."""
    assert _format_chain(None) == ""
    assert _format_chain(EOFError()) == "EOFError"
    assert _format_chain(ValueError("Invalid header")) == "ValueError: Invalid header"
    assert _format_chain(ContainerError("Failed to open container")) == "Failed to open container"

    middle = ValueError("Invalid header")
    middle.__cause__ = EOFError()
    outer = ContainerError("Failed to open container")
    outer.__cause__ = middle
    assert _format_chain(outer) == "Failed to open container: ValueError: Invalid header: EOFError"

    # A message that is already part of the text is not repeated
    outer = TargetError("Failed to map disk: unsupported sector size")
    outer.__cause__ = ContainerError("unsupported sector size")
    assert _format_chain(outer) == "Failed to map disk: unsupported sector size"

    # Non-builtin exceptions with an empty message fall back to their type name
    class CustomEmptyError(Exception):
        pass

    assert _format_chain(CustomEmptyError()) == "CustomEmptyError"
    assert _format_chain(ContainerError("")) == "ContainerError"

    # Multiline messages are flattened to a single line
    assert _format_chain(ContainerError("line 1\n  line 2")) == "line 1 line 2"

    # Cyclic exception chains terminate cleanly
    cyclic = ContainerError("Cyclic failure")
    cyclic.__cause__ = cyclic
    assert _format_chain(cyclic) == "Cyclic failure"


def test_open_all_loader_init_failure(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Test that the reason a loader failed to initiate is logged without needing debug logging."""
    path = tmp_path / "disk.img"
    path.touch()

    with (
        caplog.at_level(logging.ERROR, log.name),
        patch.object(RawLoader, "__init__", side_effect=EOFError()),
        pytest.raises(TargetError, match=r"Failed to load any of the targets:"),
    ):
        list(Target.open_all(path))

    assert "Failed to initiate loader: EOFError" in caplog.text


def test_open_all_load_failure(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Test that the reason a target failed to load is logged without needing debug logging."""
    path = tmp_path / "disk.img"
    path.touch()

    error = ContainerError("Failed to open container")
    error.__cause__ = ValueError("Invalid header")

    with (
        caplog.at_level(logging.ERROR, log.name),
        patch.object(RawLoader, "map", side_effect=error),
        pytest.raises(TargetError, match=r"Failed to load any of the targets:"),
    ):
        list(Target.open_all(path))

    # The ``TargetError`` that ``Target._load`` wraps the failure in is skipped, it says nothing about the cause
    assert (
        f"Failed to load target with loader {RawLoader(path)!r}: Failed to open container: ValueError: Invalid header"
        in caplog.text
    )
    assert "Failed to load target:" not in caplog.text


def test_open_all_no_loader(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Test that not finding any loader is distinguished from a loader that was found but failed."""
    path = tmp_path / "unknown-dir"
    path.joinpath("nested").mkdir(parents=True)
    path.joinpath("nested/file").touch()

    with pytest.raises(TargetError, match=r"Failed to find any loader for targets:"):
        list(Target.open_all(path))

    # A URI with an unknown scheme is reported as such, instead of being attempted as a raw local path
    with (
        caplog.at_level(logging.ERROR, log.name),
        pytest.raises(TargetError, match=r"Failed to find any loader for targets: \['foo://bar'\]"),
    ):
        list(Target.open_all("foo://bar"))

    assert "Unknown scheme 'foo' in foo://bar" in caplog.text
    assert "Failed to load target with loader" not in caplog.text


def test_list_children() -> None:
    """Test that ``list_children`` returns child records."""

    class MockChildTargetPlugin:
        def list_children(self) -> Iterator[ChildTargetRecord]:
            yield ChildTargetRecord(type="mock", name="child0", path="/mock/child0")
            yield ChildTargetRecord(type="mock", name="child1", path="/mock/child1")

    target = Target()
    target._child_plugins = {"mock": MockChildTargetPlugin()}

    children = list(target.list_children())
    assert len(children) == 2

    child_id, child_record = children[0]
    assert child_id == "0"
    assert child_record.type == "mock"
    assert child_record.name == "child0"
    assert child_record.path == "/mock/child0"

    child_id, child_record = children[1]
    assert child_id == "1"
    assert child_record.type == "mock"
    assert child_record.name == "child1"
    assert child_record.path == "/mock/child1"


def test_list_children_recursive() -> None:
    """Test that ``list_children(recursive=True)`` returns child records recursively."""

    class MockChildTargetPlugin:
        def list_children(self) -> Iterator[ChildTargetRecord]:
            yield ChildTargetRecord(type="mock", name="child0", path="/mock/child0")
            yield ChildTargetRecord(type="mock", name="child1", path="/mock/child1")

    class EmptyChildTargetPlugin:
        def list_children(self) -> Iterator[ChildTargetRecord]:
            return iter([])

    target = Target()
    target._child_plugins = {"mock": MockChildTargetPlugin()}

    child_0_target = Target()
    child_0_target._child_plugins = {"mock": EmptyChildTargetPlugin()}
    child_1_target = Target()
    child_1_target._child_plugins = {"mock": MockChildTargetPlugin()}

    child_1_0_target = Target()
    child_1_0_target._child_plugins = {"mock": MockChildTargetPlugin()}
    child_1_1_target = Target()
    child_1_1_target._child_plugins = {"mock": EmptyChildTargetPlugin()}

    child_target_1_0_0 = Target()
    child_target_1_0_0._child_plugins = {"mock": EmptyChildTargetPlugin()}
    child_target_1_0_1 = Target()
    child_target_1_0_1._child_plugins = {"mock": MockChildTargetPlugin()}

    target.open_child = lambda path: child_0_target if path == "/mock/child0" else child_1_target
    child_1_target.open_child = lambda path: child_1_0_target if path == "/mock/child0" else child_1_1_target
    child_1_0_target.open_child = lambda path: child_target_1_0_0 if path == "/mock/child0" else child_target_1_0_1
    child_target_1_0_1.open_child = Mock(side_effect=TargetError("Mock error"))

    children = list(target.list_children(recursive=True))

    assert [child_id for child_id, _ in children] == [
        "0",
        "1",
        "1.0",
        "1.0.0",
        "1.0.1",
        "1.0.1.0",
        "1.0.1.1",
        "1.1",
    ]
