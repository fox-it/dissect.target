from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest

from dissect.target.filesystem import VirtualFilesystem
from dissect.target.plugin import OperatingSystem
from dissect.target.plugins.os.unix.bsd.darwin.macos._os import MacOSPlugin
from tests._utils import absolute_path

if TYPE_CHECKING:
    from dissect.target.target import Target


def test_macos_os_intel64(target_macos_intel64: Target) -> None:
    """Test if we detect an Intel macOS target correctly.

    Some test files originate from a logical test image of a MacBook Pro 2019 model.

    References:
        - https://cfreds.nist.gov/all/Hexordia/2026MVSCTFMac
    """
    assert target_macos_intel64.os == OperatingSystem.MACOS
    assert target_macos_intel64.hostname == "Alexs-MacBook-Pro"
    assert target_macos_intel64.ips == ["192.168.1.190"]
    assert target_macos_intel64.version == "macOS 15.4 (24E248)"
    assert target_macos_intel64.architecture == "x86_64-apple-macos"

    users = sorted(target_macos_intel64.users(), key=lambda r: r.name)
    assert len(users) == 3

    assert users[0].name == "_dissect"
    assert users[0].passwd == "*"
    assert users[0].uid == 1337
    assert users[0].gid == 1337
    assert users[0].gecos == "Dissect"
    assert users[0].home == "/Users/dissect"
    assert users[0].shell == "/usr/bin/false"
    assert users[0].source == "/private/var/db/dslocal/nodes/Default/users/_dissect.plist"

    assert users[1].name == "alexmaurie"
    assert users[1].passwd == "********"
    assert users[1].uid == 501
    assert users[1].gid == 20
    assert users[1].gecos == "Alex Maurie"
    assert users[1].home == "/Users/alexmaurie"
    assert users[1].shell == "/bin/zsh"
    assert users[1].source == "/private/var/db/dslocal/nodes/Default/users/alexmaurie.plist"

    assert users[2].name == "root"
    assert users[2].passwd == "*"
    assert users[2].uid == 0
    assert users[2].gid == 0
    assert users[2].gecos == "System Administrator"
    assert users[2].home == "/var/root"
    assert users[2].shell == "/bin/sh"
    assert users[2].source == "/private/var/db/dslocal/nodes/Default/users/root.plist"


def test_macos_os_aarch64(target_macos_aarch64: Target) -> None:
    """Test if we detect an Apple Silicon macOS target correctly.

    Test files originate from a macOS 27.3.1 virtual machine.
    """
    assert target_macos_aarch64.os == OperatingSystem.MACOS
    assert target_macos_aarch64.hostname == "Users-Virtual-Machine"
    assert target_macos_aarch64.version == "macOS 27.3.1 (26C91)"
    assert target_macos_aarch64.architecture == "aarch64-apple-macos"


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        # Contains arm64e and arm64e.x1, which have the same CPU type
        pytest.param("aarch64/launchd", "aarch64-apple-macos", id="single-cpu-type"),
        # These contain x86_64 and arm64e, so they do not tell us the architecture without a unified log
        pytest.param("intel64/launchservicesd", None, id="multiple-cpu-types-intel64"),
        pytest.param("aarch64/launchd-26.6.2", None, id="multiple-cpu-types-aarch64"),
    ],
)
def test_macos_architecture_universal(file: str, expected: str | None, target_bare: Target) -> None:
    """Test if we determine the architecture from universal binaries correctly.

    Test files are the first 512 bytes of:

    - ``aarch64/launchd`` from a macOS 27.3.1 virtual machine
    - ``aarch64/launchd-26.6.2`` from a macOS 26.6.2 virtual machine
    - ``intel64/launchservicesd`` from the image in ``test_macos_os_intel64``, which does not have ``launchd``
    """
    fs = VirtualFilesystem()
    fs.makedirs("Applications")
    fs.makedirs("Library")
    fs.map_file("/sbin/launchd", absolute_path(f"_data/plugins/os/unix/bsd/darwin/macos/_os/{file}"))
    target_bare.filesystems.add(fs)
    target_bare.apply()

    assert target_bare.architecture == expected


@pytest.mark.parametrize(
    ("file", "uuidtext", "expected"),
    [
        pytest.param("intel64/iconservicesd", "intel64/uuidtext", "x86_64-apple-macos", id="intel64"),
        pytest.param("aarch64/xpcproxy-12.6", "aarch64/uuidtext", "aarch64-apple-macos", id="aarch64"),
        pytest.param("aarch64/xpcproxy-12.6", "intel64/uuidtext", None, id="not-in-log"),
    ],
)
def test_macos_architecture_unified_log(file: str, uuidtext: str, expected: str | None, target_bare: Target) -> None:
    """Test if we use the unified log to determine which architecture of a universal binary the machine has run.

    Test files originate from the image in ``test_macos_os_intel64`` and a macOS 12.6 virtual machine without Rosetta 2.
    The binaries are cut off after the last Mach-O header.
    """
    fs = VirtualFilesystem()
    fs.makedirs("Applications")
    fs.makedirs("Library")
    fs.map_file("/sbin/launchd", absolute_path(f"_data/plugins/os/unix/bsd/darwin/macos/_os/{file}"))
    fs.map_dir("/private/var/db/uuidtext", absolute_path(f"_data/plugins/os/unix/bsd/darwin/macos/_os/{uuidtext}"))
    target_bare.filesystems.add(fs)
    target_bare.apply()

    assert target_bare.architecture == expected


def test_macos_architecture_kernel_collection(target_bare: Target) -> None:
    """Test if we determine the architecture from the kernel collection if the system binaries are inconclusive.

    Test files are the first 512 bytes of the files from a macOS 26.6.2 virtual machine without Rosetta 2.
    """
    fs = VirtualFilesystem()
    fs.makedirs("Applications")
    fs.makedirs("Library")
    fs.map_file("/sbin/launchd", absolute_path("_data/plugins/os/unix/bsd/darwin/macos/_os/aarch64/launchd-26.6.2"))
    fs.map_file(
        "/private/var/db/KernelExtensionManagement/KernelCollections/BootKernelCollection.kc",
        absolute_path("_data/plugins/os/unix/bsd/darwin/macos/_os/aarch64/BootKernelCollection-26.6.2.kc"),
    )
    target_bare.filesystems.add(fs)
    target_bare.apply()

    assert target_bare.architecture == "aarch64-apple-macos"


def test_apfs_mounts(target_bare: Target) -> None:
    """Test that macOS firmlinks are correctly mounted."""
    mock_system_volume = VirtualFilesystem()
    mock_system_volume.__type__ = "apfs"
    mock_system_volume.apfs = Mock()
    mock_system_volume.apfs.role = Mock()
    mock_system_volume.apfs.role.name = "SYSTEM"

    mock_system_volume.makedirs("/Library")
    mock_system_volume.makedirs("/Applications")
    mock_system_volume.map_file_fh("/usr/share/firmlinks", BytesIO(b"/Applications\tApplications\n/Library\tLibrary\n"))

    mock_data_volume = VirtualFilesystem()
    mock_data_volume.__type__ = "apfs"
    mock_data_volume.apfs = Mock()
    mock_data_volume.apfs.role = Mock()
    mock_data_volume.apfs.role.name = "DATA"
    mock_data_volume.makedirs("/Library/something")
    mock_data_volume.makedirs("/Applications/Some.app")

    target_bare.filesystems.add(mock_system_volume)
    target_bare.filesystems.add(mock_data_volume)

    assert MacOSPlugin.detect(target_bare) is mock_system_volume
    target_bare._os_plugin = MacOSPlugin
    target_bare.apply()

    assert target_bare.fs.exists("/Applications")
    assert target_bare.fs.exists("/Library")
    assert target_bare.fs.exists("/Applications/Some.app")
    assert target_bare.fs.exists("/Library/something")
