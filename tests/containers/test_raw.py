from __future__ import annotations

import io
import os
from typing import TYPE_CHECKING

import pytest

from dissect.target import container
from dissect.target.containers.raw import RawContainer
from dissect.target.helpers.imagefile import ImageFile

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.skipif(not hasattr(os, "pread"), reason="os.pread is not available")
def test_raw_container_path(tmp_path: Path) -> None:
    """Test that a raw image is read in small blocks and closes its file."""
    path = tmp_path / "disk.img"
    path.write_bytes(bytes(range(256)) * 1024)

    fh = container.open(path)
    assert isinstance(fh, RawContainer)
    assert isinstance(fh.fh, ImageFile)
    assert fh.size == 256 * 1024
    fh.seek(0x1234)
    assert fh.read(4) == b"\x34\x35\x36\x37"
    assert fh.tell() == 0x1238

    fh.close()
    assert fh.fh._fh.closed


def test_raw_container_file_object() -> None:
    """Test that a file-like object is used as it is given."""
    fh = RawContainer(io.BytesIO(b"abcdef" * 1000))
    assert not isinstance(fh.fh, ImageFile)
    assert fh.size == 6000
    fh.seek(6)
    assert fh.read(6) == b"abcdef"
