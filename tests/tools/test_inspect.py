from __future__ import annotations

import pytest

from dissect.target.tools.inspect import main as target_inspect
from tests._utils import absolute_path


@pytest.mark.parametrize(
    "args",
    [
        pytest.param([], id="no-command"),
        pytest.param(["list"], id="list"),
        pytest.param(["list", "-i", "0"], id="list-index"),
    ],
)
def test_target_inspect_filesystem(
    args: list[str], capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test that ``target-inspect`` lists the filesystems, with and without a command."""
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-inspect", "filesystem", str(absolute_path("_data/tools/info/image.tar")), *args])

        assert target_inspect() == 0
        stdout, _ = capsys.readouterr()

        assert "Filesystems:" in stdout
        assert "[0]:" in stdout
