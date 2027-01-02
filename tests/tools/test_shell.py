from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import pathlib
import platform
import re
import sys
import tarfile
from collections import ChainMap
from io import BytesIO, StringIO
from pathlib import Path
from typing import IO, TYPE_CHECKING, TextIO
from unittest.mock import MagicMock, call, mock_open, patch

import pytest

from dissect.target.containers.raw import RawContainer
from dissect.target.helpers.fsutil import normalize
from dissect.target.target import Target
from dissect.target.tools.shell import (
    DebugMode,
    ExtendedCmd,
    TargetCli,
    TargetHubCli,
    arg_str_to_arg_list,
    build_pipe,
    build_pipe_stdout,
    run_cli,
)
from dissect.target.tools.shell import main as target_shell
from dissect.target.tools.utils import fs
from tests._utils import absolute_path

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from pytest_benchmark.fixture import BenchmarkFixture


try:
    import pexpect
    import pexpect.expect

    HAS_PEXPECT = True
except ImportError:
    HAS_PEXPECT = False

GREP_MATCH = "test1 and test2"
GREP_MISSING = "test2 alone"
INPUT_STREAM = f"""
    line 1
    test1 alone
    {GREP_MATCH}
    {GREP_MISSING}
    last line
"""


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test.")
def test_build_pipe() -> None:
    pipeparts = [
        "grep",
        "test2",
        "|",
        "grep",
        "test1",
    ]

    with build_pipe(pipeparts) as (pipe_stdin, pipe_stdout):
        print(INPUT_STREAM, file=pipe_stdin)

    output = pipe_stdout.read().decode("utf-8").strip()
    assert output == GREP_MATCH


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test.")
def test_build_pipe_nonexisting_command() -> None:
    dummy_command = "non-existing-command"
    pipeparts = ["grep", "test1", "|", dummy_command]
    input_stream = "input data test1"

    with (
        pytest.raises(OSError, match="No such file or directory: 'non-existing-command'"),
        build_pipe_stdout(pipeparts) as pipe_stdin,
    ):
        print(input_stream, file=pipe_stdin)

    with (
        pytest.raises(OSError, match="No such file or directory: 'non-existing-command'"),
        build_pipe(pipeparts) as (pipe_stdin, _),
    ):
        print(input_stream, file=pipe_stdin)


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test.")
def test_build_pipe_broken_pipe() -> None:
    # `ls` command does not accept stdin, so pipe closes prematurely
    pipeparts = ["grep", "test1", "|", "ls"]
    input_stream = "input data test1"

    # there should be no errors raised
    with build_pipe(pipeparts) as (pipe_stdin, _):
        print(input_stream, file=pipe_stdin)

    # there should be no errors raised
    with build_pipe_stdout(pipeparts) as pipe_stdin:
        print(input_stream, file=pipe_stdin)


def test_targethubcli_autocomplete_enter(make_mock_targets: Callable) -> None:
    target1, target2 = make_mock_targets(2)

    target1.hostname = "dev-null-1.localhost"
    target2.hostname = "dev-null-2.localhost"

    hub_cli = TargetHubCli([target1, target2], TargetCli)
    suggestions = hub_cli.complete_enter("dev-", "enter dev-", 6, 10)
    assert suggestions == [
        "dev-null-1.localhost",
        "dev-null-2.localhost",
    ]

    suggestions = hub_cli.complete_enter("dev-null-1", "enter dev-null-1", 6, 16)
    assert suggestions == ["dev-null-1.localhost"]

    suggestions = hub_cli.complete_enter("xxx-", "enter xxx-", 6, 10)
    assert suggestions == []

    suggestions = hub_cli.complete_enter("1", "enter 1", 6, 7)
    assert suggestions == ["1"]


def test_debug_mode_parsing() -> None:
    """Test that we correctly parse various ways of toggling debug mode."""
    cli = ExtendedCmd()

    assert cli.debug == DebugMode.OFF

    cli.do_debug("pm")
    assert cli.debug == DebugMode.POST_MORTEM

    cli.do_debug("on")
    assert cli.debug == DebugMode.ON

    cli.do_debug("off")
    assert cli.debug == DebugMode.OFF

    cli.do_debug("")
    assert cli.debug == DebugMode.ON

    cli.do_debug("")
    assert cli.debug == DebugMode.OFF

    cli.do_debug("postmortem")
    assert cli.debug == DebugMode.POST_MORTEM


def test_extended_cmd_lcd_and_lpwd(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test that do_lcd correctly changes the local directory and do_lpwd prints the local working directory."""
    cli = ExtendedCmd()
    start_dir = tmp_path / "start"
    next_dir = tmp_path / "next"
    start_dir.mkdir()
    next_dir.mkdir()

    monkeypatch.chdir(start_dir)

    assert cli.cmd_lcd(argparse.Namespace(path=str(next_dir)), sys.stdout) is False

    # The current working directory should be updated to the new directory after a successful cd
    assert str(Path.cwd()) == str(next_dir)

    # _local_prev_dir should be updated to the previous directory after a successful cd
    assert cli._local_prev_dir == str(start_dir)

    # The output should indicate that the local directory has changed to the new directory
    out = capsys.readouterr().out
    assert f"Local directory changed to {next_dir}" in out

    # do_lpwd should print the current local working directory, which should be the new directory
    assert cli.do_lpwd("") is False
    out = capsys.readouterr().out
    assert out.strip() == str(next_dir)


def test_extended_cmd_do_shell_runs_subprocess() -> None:
    """Test that do_shell correctly runs a subprocess for non-cd commands."""
    cli = ExtendedCmd()

    with patch("dissect.target.tools.shell.subprocess.run") as mocked_run:
        assert cli.do_shell("echo hello") is False

    mocked_run.assert_called_once_with("echo hello", shell=True, check=False)


def test_extended_cmd_do_shell_cd_delegates_to_lcd() -> None:
    """Test that !cd (do_shell with a cd command) correctly delegates to cmd_lcd."""
    cli = ExtendedCmd()

    with patch.object(ExtendedCmd, "cmd_lcd", autospec=True, return_value=False) as mocked_cmd_lcd:
        assert cli.do_shell("cd /tmp") is False

    mocked_cmd_lcd.assert_called_once_with(cli, argparse.Namespace(path="/tmp"), sys.stdout)


def test_extended_cmd_onecmd_bang_delegates_to_do_shell() -> None:
    """Test that onecmd with a bang command correctly delegates to do_shell."""
    cli = ExtendedCmd()

    with patch.object(ExtendedCmd, "do_shell", autospec=True, return_value=False) as mocked_do_shell:
        cli.onecmd("!echo hello")

    mocked_do_shell.assert_called_once_with(cli, "echo hello")


def test_run_cli_postmortem() -> None:
    """Test that we correctly start a pdb post-mortem session."""

    class DummyCli:
        def __init__(self) -> None:
            self.debug = DebugMode.POST_MORTEM
            self._calls = 0

        def cmdloop(self) -> None:
            self._calls += 1
            if self._calls == 1:
                raise RuntimeError("boom")

        def postloop(self) -> None:
            return None

    cli = DummyCli()

    mock_debugger = MagicMock()

    with patch("dissect.target.tools.shell._get_debugger", return_value=mock_debugger):
        run_cli(cli)

    mock_debugger.post_mortem.assert_called_once()


def test_targetcli_autocomplete_spaces(target_bare: Target, tmp_path: Path) -> None:
    (tmp_path / "System Volume Information").mkdir()
    (tmp_path / "System Log.txt").touch()
    target_bare.fs.map_dir("/", tmp_path)
    cli = TargetCli(target_bare)

    suggestions = cli.completedefault("Sys", "ls Sys", 3, 6)
    assert sorted(arg_str_to_arg_list(item) for item in suggestions) == [
        ["System Log.txt"],
        ["System Volume Information/"],
    ]


def test_targetcli_autocomplete(target_bare: Target, tmp_path: Path) -> None:
    base_path = "base-path"

    subfolder_name = "subfolder"
    subfile_name = "subfile"
    subpath_mismatch = "mismatch"

    tmp_path.joinpath(base_path).mkdir()
    tmp_path.joinpath(base_path, subfolder_name).mkdir()
    tmp_path.joinpath(base_path, subfile_name).touch()
    tmp_path.joinpath(base_path, subpath_mismatch).touch()
    target_bare.fs.map_dir("/", tmp_path)
    target_cli = TargetCli(target_bare)

    suggestions = target_cli.completedefault("sub", f"ls {base_path}/sub", 3 + len(base_path), 3 + len(base_path) + 3)

    # We expect folder suggestions to be trailed with a '/'
    assert suggestions == [f"{subfolder_name}/", subfile_name]


@pytest.fixture
def targetrc_file() -> Iterator[list[str]]:
    content = """
    ls
        # This is a comment line and should be ignored
    ll
    """

    original_open = pathlib.Path.open

    def custom_open(self: Path, *args, **kwargs) -> IO:
        if self.name.endswith(".targetrc"):
            return mock_open(read_data=content)()
        return original_open(self, *args, **kwargs)

    with patch("pathlib.Path.open", custom_open):
        yield ["ls", "ll"]


def test_targetcli_targetrc(target_bare: Target, targetrc_file: list[str]) -> None:
    with patch.object(TargetCli, "onecmd", autospec=True) as mock_onecmd:
        cli = TargetCli(target_bare)

        cli.preloop()

        expected_calls = [call(cli, cmd) for cmd in targetrc_file]
        mock_onecmd.assert_has_calls(expected_calls, any_order=False)


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test.")
def test_pipe_symbol_parsing(capfd: pytest.CaptureFixture, target_bare: Target) -> None:
    cli = TargetCli(target_bare)

    def mock_func(func_args: list[str], func_stdout: TextIO) -> None:
        # if the operation of parsing out the first `|` was successful,
        # `mock_func` should receive an empty `func_args` list
        assert len(func_args) == 0

        print(INPUT_STREAM, file=func_stdout)

    command_args_str = "|grep test2|grep test1"

    cli._exec(mock_func, command_args_str)

    sys.stdout.flush()
    sys.stderr.flush()

    captured = capfd.readouterr()

    assert GREP_MATCH in captured.out
    assert GREP_MISSING not in captured.out


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test.")
def test_exec_target_command(capfd: pytest.CaptureFixture, target_default: Target) -> None:
    cli = TargetCli(target_default)
    # `users` from the general OSPlugin does not ouput any records, but as the
    # ouput is piped to, the records are transformed to a binary record stream,
    # so we pipe it through rdump to get a correct count of 0 from wc.
    cli.default("users | rdump | wc -l")

    sys.stdout.flush()
    sys.stderr.flush()

    captured = capfd.readouterr()

    assert captured.out.endswith("0\n")


def test_target_cli_ls(target_win: Target, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    # disable colorful output in `target-shell`
    monkeypatch.setattr(fs, "LS_COLORS", {})

    cli = TargetCli(target_win)
    cli.onecmd("ls")

    captured = capsys.readouterr()
    assert captured.out == "c:\nsysvol" + "\n"


def test_target_cli_info(target_win: Target, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    # disable colorful output in `target-shell`
    monkeypatch.setattr(fs, "LS_COLORS", {})

    cli = TargetCli(target_win)
    cli.onecmd("info")

    captured = capsys.readouterr()
    # Check if common keywords are present in output
    assert all(key in captured.out for key in ["Hostname", "path", "Os"])


def test_redirect_simple_ls(tmp_path: Path, target_win: Target, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fs, "LS_COLORS", {"di": "\033[34m", "fi": "\033[0m"})
    cli = TargetCli(target_win)
    out_file = tmp_path / "ls_out.txt"
    cli.onecmd(f'ls > "{out_file}"')
    content = out_file.read_text()
    # Should not contain color codes
    assert "\033[" not in content
    # Should contain expected output
    assert "c:" in content
    assert "sysvol" in content


def test_target_cli_ls_file(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    # disable colorful output in `target-shell`
    monkeypatch.setattr(fs, "LS_COLORS", {})

    # ls on a file gives ls output
    out, _ = run_target_shell(
        monkeypatch,
        capsys,
        str(absolute_path("_data/filesystems/squashfs/gzip.sqfs")),
        "ls -l small-file",
    )
    assert "1000 1000          9 2022-12-05T18:53:05.000000+00:00" in out

    # ls on a non-existing path does not break
    out, _ = run_target_shell(
        monkeypatch,
        capsys,
        str(absolute_path("_data/filesystems/squashfs/gzip.sqfs")),
        "ls -l this-path-does-not-exist",
    )
    assert out == "gzip.sqfs:/$ ls: cannot access /this-path-does-not-exist: No such file or directory\ngzip.sqfs:/$ \n"


def test_target_cli_hash_checksums(target_unix: Target, capsys: pytest.CaptureFixture) -> None:
    target_unix.fs.map_file_fh("/test-file", BytesIO(b"Hello world!"))

    cli = TargetCli(target_unix)

    cli.onecmd("md5sum /test-file")
    assert "86fb269d190d2c85f6e0468ceca42a20  /test-file" in capsys.readouterr().out

    cli.onecmd("sha1sum /test-file")
    assert "d3486ae9136e7856bc42212385ea797094475802  /test-file" in capsys.readouterr().out

    cli.onecmd("sha256sum /test-file")
    assert "c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a  /test-file" in capsys.readouterr().out


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test")
def test_redirect_pipe(tmp_path: Path, target_win: Target, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fs, "LS_COLORS", {"di": "\033[34m", "fi": "\033[0m"})
    cli = TargetCli(target_win)
    out_file = tmp_path / "ls_grep_out.txt"
    # Simulate a pipeline: ls | grep sysvol > out_file
    cli.onecmd(f"ls | grep sysvol > {out_file}")
    content = out_file.read_text()
    assert "sysvol" in content
    assert "\033[" not in content


@pytest.mark.skipif(platform.system() == "Windows", reason="Unix-specific test")
def test_redirect_syntax_error(target_win: Target, capsys: pytest.CaptureFixture) -> None:
    cli = TargetCli(target_win)
    # Redirect before pipe should fail
    cli.onecmd("ls > out.txt | grep sysvol")
    captured = capsys.readouterr()
    assert "Syntax error" in captured.out


@pytest.mark.parametrize(
    ("folders", "files", "save", "expected"),
    [
        ("/a/b/c|/d", "/a/1.txt|/a/b/2.txt|/d/3.txt", "/a", "a|a/1.txt|a/b|a/b/2.txt|a/b/c"),
        ("/a/b/c|/d", "/a/1.txt|/b/2.txt|/d/3.txt", "/d", "d|d/3.txt"),
        ("/a/b/c|/d", "/a/1.txt|/b/2.txt|/d/3.txt", "/b", "b|b/2.txt"),
        ("/p/q/n", "/p/q/n/1.txt", "/p/q/n/1.txt", "1.txt"),
        ("/p/q/n", "/p/q/n/1.txt|2.txt", "/p/q/n/1.txt", "1.txt"),
        (
            "/save_test/bin|save_test/data",
            "/save_test/data/hello|/save_test/bin/world",
            "/save_test",
            "save_test|save_test/bin|save_test/bin/world|save_test/data|save_test/data/hello",
        ),
    ],
)
def test_target_cli_save(
    target_win: Target, tmp_path: Path, folders: str, files: str, save: str, expected: str
) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir(parents=True, exist_ok=True)

    cli = TargetCli(target_win)
    for folder in folders.split("|"):
        target_win.fs.root.makedirs(folder)
    for _file in files.split("|"):
        target_win.fs.root.map_file_fh(_file, BytesIO(_file.encode("utf-8")))
    args = argparse.Namespace(path=[save], out=output_dir, verbose=False)
    cli.cmd_save(args, sys.stdout)

    def _map_function(path: Path) -> str:
        relative_path = str(path.relative_to(output_dir))
        return normalize(relative_path, sep=target_win.fs.sep)

    path_map = (_map_function(path) for path in output_dir.rglob("*"))
    tree = "|".join(sorted(path_map))

    assert tree == expected


def run_target_shell(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: str | list, stdin: str
) -> tuple[str, str]:
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-shell"] + (argv if isinstance(argv, list) else [argv]))
        m.setattr("sys.stdin", StringIO(stdin))
        m.setenv("NO_COLOR", "1")
        m.setenv("NO_PROMPT_TOOLKIT", "1")
        target_shell()
        return capsys.readouterr()


@pytest.mark.parametrize(
    ("provided_input", "expected_output"),
    [
        ("hello", "world.txt"),  # Latin
        ("ħēļľŏ", "ŵőřŀđ.txt"),  # Latin Extended-A
        ("مرحبًا", "عالم.txt"),  # Arabic
        ("你好", "世界.txt"),  # Chinese Simplified
        ("привет", "мир.txt"),  # Cyrillic
        ("🕵🕵🕵", "👀👀👀.txt"),  # Emoji
    ],
)
def test_target_cli_unicode_argparse(
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    provided_input: str,
    expected_output: str,
) -> None:
    out, err = run_target_shell(
        monkeypatch,
        capsys,
        str(absolute_path("_data/tools/shell/unicode.tar")),
        f"ls unicode/charsets/{provided_input}",
    )
    out = out.replace("unicode.tar:/$", "").strip()
    assert out == expected_output
    assert "unrecognized arguments" not in err


def test_shell_cmd_alias(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """Test if alias commands call their parent attribute correctly."""
    target_path = str(absolute_path("_data/tools/info/image.tar"))

    # 'dir' and 'ls' should return the same output
    dir_out, _ = run_target_shell(monkeypatch, capsys, target_path, "dir")
    ls_out, _ = run_target_shell(monkeypatch, capsys, target_path, "ls")
    assert dir_out == ls_out

    # ll is not really a standard aliased command so we test that separately.
    ls_la_out, _ = run_target_shell(monkeypatch, capsys, target_path, "ls -la")
    ll_out, _ = run_target_shell(monkeypatch, capsys, target_path, "ll")
    assert ls_la_out == ll_out


def test_shell_cli_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    target_path = str(absolute_path("_data/tools/info/image.tar"))
    dir_out, _ = run_target_shell(monkeypatch, capsys, target_path, "dir")
    ls_out, _ = run_target_shell(monkeypatch, capsys, [target_path, "-c", "dir"], "")
    assert dir_out == "ubuntu:/$ " + ls_out + "ubuntu:/$ \n"


def test_shell_cmd_alias_runtime(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """Test if alias commands call their parent attribute correctly."""
    target_path = str(absolute_path("_data/tools/info/image.tar"))

    # 'list' and 'ls' should return the same output after runtime aliasing
    list_out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias list=ls xxl='ls -la'\nlist")
    sys.stdout.flush()
    ls_out, _ = run_target_shell(monkeypatch, capsys, target_path, "ls")
    assert list_out == "ubuntu:/$ " + ls_out

    # list aliases
    sys.stdout.flush()
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias")
    assert out == "ubuntu:/$ alias list=ls\nalias xxl=ls -la\nubuntu:/$ \n"

    # list single aliases
    sys.stdout.flush()
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias list")
    assert out == "ubuntu:/$ alias list=ls\nubuntu:/$ \n"

    # unalias
    sys.stdout.flush()
    run_target_shell(monkeypatch, capsys, target_path, "unalias xxl")
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias")
    assert out == "ubuntu:/$ alias list=ls\nubuntu:/$ \n"

    # unalias multiple and non-existant
    sys.stdout.flush()
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "unalias list abc")
    assert out == "ubuntu:/$ alias abc not found\nubuntu:/$ \n"

    # alias multiple broken - b will be empty
    sys.stdout.flush()
    run_target_shell(monkeypatch, capsys, target_path, "alias a=1 b=")
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias")
    assert out == "ubuntu:/$ alias a=1\nalias b=\nubuntu:/$ \n"

    # alias set/get mixed
    sys.stdout.flush()
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias b=1 a")
    assert out == "ubuntu:/$ alias a=1\nubuntu:/$ \n"

    # alias with other symbols not allowed due to parser difference
    sys.stdout.flush()
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "alias b+1")
    assert out.find("*** Unhandled error: Token not allowed") > -1


def test_shell_hostname_escaping(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, tmp_path: Path
) -> None:
    """Test if we properly escape hostnames in the base prompt."""
    tmp_path.joinpath("etc").mkdir()
    tmp_path.joinpath("var").mkdir()
    tmp_path.joinpath("opt").mkdir()
    tmp_path.joinpath("etc/hostname").write_bytes(b"hostname\x00\x01\x02\x03")

    sys.stdout.flush()
    out, _ = run_target_shell(monkeypatch, capsys, str(tmp_path), "\n")

    assert "hostname\\x00\\x01\\x02\\x03" in out


@pytest.mark.skipif(not HAS_PEXPECT, reason="requires pexpect")
@pytest.mark.skipif(
    platform.system() == "Windows",
    reason="pexpect.spawn not available on Windows",
)
def test_shell_prompt_tab_autocomplete() -> None:
    """Test the prompt tab-autocompletion."""
    ANSI_ESCAPE = re.compile(rb"\x07|\x08|\x0d|\x7f|\x1b[@-_][0-?]*[ -/]*[@-~]")
    original_new_data = pexpect.expect.Expecter.new_data

    def ansi_new_data(cls: pexpect.expect.Expecter, data: bytes) -> int | None:
        """Matches on carriage returns (``\x0d`` / ``\r``) so change your ``child.expect()`` calls accordingly."""
        return original_new_data(cls, ANSI_ESCAPE.sub(b"", data))

    target_path = absolute_path("_data/tools/info/image.tar")

    with patch("pexpect.expect.Expecter.new_data", new=ansi_new_data):
        # We set NO_COLOR=1 so that the output is not colored and easier to match
        env = ChainMap(os.environ, {"NO_COLOR": "1", "NO_PROMPT_TOOLKIT": "1"})
        child = pexpect.spawn("target-shell", args=[str(target_path)], env=env)

        # increase window size to avoid line wrapping
        child.setwinsize(100, 100)

        if platform.python_implementation() == "PyPy":
            major, minor, _patch = tuple(map(int, platform.python_version_tuple()))
            if major < 3 or (major == 3 and (minor < 10 or (minor == 10 and _patch < 14))):
                child.expect_exact(
                    "Note for users of PyPy < 3.10.14:\n"
                    "Autocomplete might not work due to an outdated version of pyrepl/readline.py\n"
                    "To fix this, please update your version of PyPy.\n",
                    timeout=30,
                )
                child.kill(9)  # 🔫
                return

            pytest.skip("PyPy in CI does not have a functional readline")

        child.expect_exact("ubuntu:/$ ", timeout=30)
        # this should auto complete to `ls /home/user`
        child.send("ls /home/u\t")
        # expect the prompt to be printed again
        child.expect_exact("ls /home/user/", timeout=5)
        # execute the autocompleted command
        child.send("\n")
        # we expect the files in /home/user to be printed
        child.expect_exact(".bash_history\n.zsh_history\n", timeout=5)
        child.expect_exact("ubuntu:/$ ", timeout=5)

        # send partial ls /etc/ command
        child.send("ls /etc/")

        # we send two TABS to get the list of files in /etc/
        child.send("\t\t")

        # expect the files in /etc/ to be printed
        child.expect(
            r"hosts\s+localtime\s+network\/\s+os-release\s+passwd\s+shadow\s+timezone\s*ubuntu:\/\$ ls \/etc\/",
            timeout=5,
        )

        # send newline to just list everything in /etc/
        child.send("\n")
        # expect the last few files in /etc/ to be printed
        child.expect_exact("shadow\ntimezone\n", timeout=5)

        # exit the shell
        child.expect_exact("ubuntu:/$ ", timeout=5)
        child.sendline("exit")
        child.expect(pexpect.EOF, timeout=5)


@pytest.mark.benchmark
@pytest.mark.parametrize(
    "args",
    [
        pytest.param(""),  # no flags
        pytest.param("-l"),  # long listing
    ],
)
@pytest.mark.parametrize("warm_cache", [True, False], ids=["warm_cache", "cold_cache"])
def test_benchmark_ls_bin(
    benchmark: BenchmarkFixture,
    args: str,
    warm_cache: bool,
    capsys: pytest.CaptureFixture,
) -> None:
    """Benchmark ls command with different parameters with a /bin directory containing ~1000 files.

    The image only contains a /bin directory with ~1000 files and an /etc directory with some configuration files.
    The rest of the filesystem is not included.

    The /bin files are all sparse (filled with zeros).
    The files in /etc do contain data.

    The source image is stored compressed in the test data directory to save space.
    Compressed size is 100kb and decompresses to 5mb.

    How to reproduce the test image
    ===============================

    source: debian-live-13.3.0-amd64-standard.iso
    sha256: ee2b3d5f9bc67d801eefeddbd5698efbb0b35358724b7ed3db461be3f5e7ecd6
    extract /run/live/medium/filesystem.squashfs from the ISO
    sha256 of filesystem.squashfs: 12a5feba804e23823917fa85a86814ec9953e2321c1bc4fc67c729d023ba115c

    Extract walkfs for /bin so we can recreate the same file structure with sparse files.
    Save some files from /etc to have some non-sparse files as well:

        $ target-shell filesystem.squashfs
        localhost.localdomain:/$ walkfs --walkfs-path /bin > /tmp/walkfs-bin.records
        localhost.localdomain:/$ save -o /tmp/etc /etc/debian_version /etc/group /etc/hostname
        localhost.localdomain:/$ save -o /tmp/etc /etc/hosts /etc/os-release /etc/passwd /etc/shadow

    Create a raw image and format it with ext4, then mount it:

        $ qemu-img create -f raw debian-trixie-bin-ext4.raw 5M
        $ sudo qemu-nbd --connect=/dev/nbd0 debian-trixie-bin-ext4.raw -f raw
        $ sudo mkfs.ext4 -m 0 /dev/nbd0
        $ sudo mount /dev/nbd0 /mnt/debian-rw

    Use a small Python script to recreate the files (sparse) from walkfs input, preserving permissions and timestamps
    Copy the files from /etc to the mount:

        $ python3 create-walkfs-sparse.py /tmp/walkfs-bin.records /mnt/debian-rw /tmp/etc

    Finally, gzip the raw image to save space:

        $ sync
        $ sudo umount /mnt/debian-rw
        $ sudo qemu-nbd --disconnect /dev/nbd0
        $ gzip debian-trixie-bin-ext4.raw
    """
    with gzip.open(absolute_path("_data/filesystems/ext4/debian-trixie-bin-ext4.raw.gz"), "rb") as fh:
        raw_image = fh.read()

    container = RawContainer(BytesIO(raw_image))

    t = Target()
    t.disks.add(container)
    t.apply()

    target_cli = TargetCli(t)
    cmd = f"ls {args} /bin"

    if warm_cache:
        target_cli.onecmd(cmd)

    benchmark(target_cli.onecmd, cmd)

    out, err = capsys.readouterr()
    assert not err
    assert "bash" in out
    assert "zgrep" in out


@pytest.mark.parametrize(
    ("tar_args", "outname"),
    [
        ("-cvf", "out.tar"),
        ("-cvzf", "out.tar.gz"),
        ("-cvjf", "out.tar.bz2"),
        ("-cvJf", "out.tar.xz"),
    ],
)
def test_target_cli_tar_symlink(tmp_path: Path, tar_args: str, outname: str, capsys: pytest.CaptureFixture) -> None:
    """Test that we can correctly tar symlinks, and that the metadata of the symlink and its target are preserved."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    outpath = tmp_path / outname
    cli.onecmd(f"tar {tar_args} {outpath.as_posix()} /path")
    captured = capsys.readouterr()
    assert (
        captured.err
        == """\
a path
a path/to
a path/to/symlink
a path/to/symlink/target
a path/to/target
"""
    )
    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == [
            "path",
            "path/to",
            "path/to/symlink",
            "path/to/symlink/target",
            "path/to/target",
        ]
        tarinfo = tar.getmember("path/to/symlink")
        assert tarinfo.isdir()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0
        assert tarinfo.mtime == 1775548971.2269063
        assert tarinfo.pax_headers["atime"] == "1775548971.198906"
        assert tarinfo.pax_headers["ctime"] == "1775548971.2269063"

        tarinfo = tar.getmember("path/to/symlink/target")
        assert tarinfo.issym()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0
        assert tarinfo.linkname == "../target"
        assert tarinfo.mtime == 1775548971.2269063
        assert tarinfo.pax_headers["atime"] == "1775548971.2269063"
        assert tarinfo.pax_headers["ctime"] == "1775548971.2269063"

        tarinfo = tar.getmember("path/to/target")
        assert tarinfo.issym()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0
        assert tarinfo.linkname == "symlink/target"
        assert tarinfo.mtime == 1775548971.214906
        assert tarinfo.pax_headers["atime"] == "1775548971.214906"
        assert tarinfo.pax_headers["ctime"] == "1775548971.214906"


def test_target_cli_tar_file_types(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Test that we can correctly tar different file types, and that the metadata of the files are preserved."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    outpath = tmp_path / "out.tar"
    cli.onecmd(f"tar -cf {outpath.as_posix()} /files")
    captured = capsys.readouterr()

    # tar should skip the unix socket and print warning, but should still include the other files and directories
    assert captured.err == "tar: /files/pipes/unix.sock: unsupported file type, skipping\n"

    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == [
            "files",
            "files/block",
            "files/block/md0",
            "files/block/ram0",
            "files/char",
            "files/char/zero",
            "files/links",
            "files/links/README-hardlink.txt",
            "files/links/README-symlink.txt",
            "files/pipes",
            "files/pipes/fifo",
        ]
        # Block devices
        tarinfo = tar.getmember("files/block/md0")
        assert tarinfo.isblk()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0
        tarinfo = tar.getmember("files/block/ram0")
        assert tarinfo.isblk()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0

        # Char device
        tarinfo = tar.getmember("files/char/zero")
        assert tarinfo.ischr()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0

        # Regular files
        tarinfo = tar.getmember("files/links/README-hardlink.txt")
        assert tarinfo.isreg()
        assert tarinfo.gid == 1000
        assert tarinfo.uid == 1000
        tarinfo = tar.getmember("files/links/README-symlink.txt")
        assert tarinfo.issym()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0

        # FIFO pipe
        tarinfo = tar.getmember("files/pipes/fifo")
        assert tarinfo.isfifo()
        assert tarinfo.gid == 0
        assert tarinfo.uid == 0
        assert tarinfo.mtime == 1775548986.923013
        assert tarinfo.pax_headers["atime"] == "1775548986.923013"
        assert tarinfo.pax_headers["ctime"] == "1775548986.923013"
        assert tarinfo.pax_headers["LIBARCHIVE.creationtime"] == "1775548986.923013"


def test_target_cli_tar_hardlink(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Test that we can correctly tar hardlinks, and that the metadata of the hardlink and its target are preserved."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    outpath = tmp_path / "out.tar"
    cli.onecmd(f"tar -cvf {outpath.as_posix()} README.txt /files/links/README-hardlink.txt")
    captured = capsys.readouterr()
    assert captured.err == "a README.txt\na files/links/README-hardlink.txt\n"
    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == ["README.txt", "files/links/README-hardlink.txt"]
        tarinfo = tar.getmember("README.txt")
        assert tarinfo.isreg()
        assert (
            hashlib.sha256(tar.extractfile(tarinfo).read()).hexdigest()
            == "1e340358aabb36cb3bf24d8adb0060bf54b0b9fcad94a79d0e8ca96c7930dc6a"
        )
        tarinfo = tar.getmember("files/links/README-hardlink.txt")
        assert tarinfo.islnk()
        assert tarinfo.linkname == "README.txt"


def test_target_cli_tar_relative_paths(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Test that we can use relative paths, and it's correctly resolved based on the current working directory."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    outpath = tmp_path / "out.tar"
    cli.onecmd("cd /files")

    # test that we can tar the current directory with relative paths
    cli.onecmd(f"tar -cvf {outpath.as_posix()} .")
    captured = capsys.readouterr()
    assert (
        captured.err
        == """\
a .
a ./block
a ./block/ram0
a ./block/md0
a ./char
a ./char/zero
a ./links
a ./links/README-symlink.txt
a ./links/README-hardlink.txt
a ./pipes
a ./pipes/fifo
a ./pipes/unix.sock
tar: /files/pipes/unix.sock: unsupported file type, skipping
"""
    )

    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == [
            ".",
            "./block",
            "./block/md0",
            "./block/ram0",
            "./char",
            "./char/zero",
            "./links",
            "./links/README-hardlink.txt",
            "./links/README-symlink.txt",
            "./pipes",
            "./pipes/fifo",
        ]

    # test that we can also use relative paths that go up the directory tree
    cli.onecmd(f"tar -cvf {outpath.as_posix()} ../files")
    captured = capsys.readouterr()
    assert (
        captured.err
        == """\
a files
a files/block
a files/block/ram0
a files/block/md0
a files/char
a files/char/zero
a files/links
a files/links/README-symlink.txt
a files/links/README-hardlink.txt
a files/pipes
a files/pipes/fifo
a files/pipes/unix.sock
tar: /files/../files/pipes/unix.sock: unsupported file type, skipping
"""
    )
    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == [
            "files",
            "files/block",
            "files/block/md0",
            "files/block/ram0",
            "files/char",
            "files/char/zero",
            "files/links",
            "files/links/README-hardlink.txt",
            "files/links/README-symlink.txt",
            "files/pipes",
            "files/pipes/fifo",
        ]

    # check if leading `../` is correctly stripped
    cli.onecmd("cd /files/block")
    cli.onecmd(f"tar -cvf {outpath.as_posix()} ../../README.txt")
    captured = capsys.readouterr()
    assert captured.err == "a README.txt\n"
    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == ["README.txt"]


def test_target_cli_tar_dereference(tmp_path: Path) -> None:
    """Test archiving of symlink with and without dereference option."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    outpath = tmp_path / "out.tar"

    # without dereference, the symlink should be archived as a symlink
    cli.onecmd(f"tar -cf {outpath.as_posix()} /files/links/README-symlink.txt")
    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == ["files/links/README-symlink.txt"]
        tarinfo = tar.getmember("files/links/README-symlink.txt")
        assert tarinfo.issym()
        assert tarinfo.linkname == "../../README.txt"

    # with dereference, the symlink should be archived as a regular file with the content of the target
    cli.onecmd(f"tar --dereference -cf {outpath.as_posix()} /files/links/README-symlink.txt")
    assert outpath.is_file()
    with tarfile.open(outpath, "r:*") as tar:
        members = tar.getnames()
        assert sorted(members) == ["files/links/README-symlink.txt"]
        tarinfo = tar.getmember("files/links/README-symlink.txt")
        assert tarinfo.isreg()
        assert (
            tar.extractfile(tarinfo).read()
            == b"""\
# Creating this image

qemu-img create -f raw image.ext4 140k
sudo mkfs.ext4 -I 256 -b 1024 -i 2048 image.ext4 -U e0c3d987-a36c-4f9e-9b2f-90e633d7d7a1

## Mounting the image

sudo modprobe nbd
sudo qemu-nbd --connect=/dev/nbd0 image.ext4 --format=raw
sudo mkdir /mnt/image
sudo mount /dev/nbd0 /mnt/image -o noatime

## Create symlink data

cd /mnt/image
sudo mkdir -p ./path/to/symlink
sudo ln -s symlink/target ./path/to/target
sudo ln -s ../target ./path/to/symlink/target

## Create files data

cd /mnt/image
sudo mkdir -p ./files/{block,char,links,pipes}
sudo mknod ./files/block/ram0 b 1 0
sudo mknod ./files/block/md0 b 9 0

sudo mknod ./files/char/zero c 1 5

sudo ln -s ../../README.txt ./files/links/README-symlink.txt
sudo ln ./README.txt ./files/links/README-hardlink.txt

sudo mkfifo ./files/pipes/fifo
sudo socat UNIX-LISTEN:./files/pipes/unix.sock,fork,unlink-close=0 -
"""
        )


def test_target_cli_tar_unknown_path(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Test that we correctly handle unknown paths when trying to tar."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    outpath = tmp_path / "out.tar"

    cli.onecmd(f"tar -cvf {outpath.as_posix()} missing.txt")
    captured = capsys.readouterr()
    assert captured.err == "tar: missing.txt: No such file or directory\n"
    assert outpath.is_file()


def test_target_cli_unsupported_plugin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """Test if the output of an unsupported plugin invocation in target-shell is not too verbose."""
    target_path = str(absolute_path("_data/tools/info/image.tar"))
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "msn")
    assert out == "ubuntu:/$ Unsupported function `msn` for this target with OS linux\nubuntu:/$ \n"


def test_target_cli_unsupported_plugin_debug_on(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """Test if the output of an unsupported plugin invocation in target-shell is not too verbose (debug on)."""
    target_path = str(absolute_path("_data/tools/info/image.tar"))
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "debug on\nmsn")
    # test if we get a summary of exceptions on unsupported plugin invocation
    assert "UnsupportedPluginError: No Microsoft MSN installs found on target" in out
    assert "UnsupportedPluginError: Unsupported function `msn` for this target with OS linux" in out


def test_target_cli_unsupported_plugin_debug_pm(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """Test if the output of an unsupported plugin invocation in target-shell is not too verbose (debug pm)."""
    target_path = str(absolute_path("_data/tools/info/image.tar"))
    out, _ = run_target_shell(monkeypatch, capsys, target_path, "debug pm\nmsn")
    # test if we drop into the debugger on unsupported plugin invocation
    assert "->" in out
    assert "raise UnsupportedPluginError" in out
    assert ("ipdb>" in out) or ("(Pdb)" in out)  # ipdb or pdb depending on availability


def test_target_cli_tar_windows_ntfs(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Test tar works correctly on an NTFS filesystem (mounted under c:/)."""
    target = Target.open(absolute_path("_data/filesystems/ntfs/ntfs.qcow2"), apply=True)
    cli = TargetCli(target)

    # Test relative paths
    outpath = tmp_path / "out.tar"
    cli.onecmd("cd c:/Users/User/Downloads")
    cli.onecmd(f"tar -cvf {outpath.as_posix()} ../Downloads")
    captured = capsys.readouterr()
    assert "No such file or directory" not in captured.err
    assert outpath.is_file()
    assert outpath.stat().st_size > 0
    with tarfile.open(outpath, "r:*") as tar:
        members = sorted(tar.getnames())
    assert members == ["Downloads", "Downloads/logo-konami.svg"]

    # Test relative paths with traversals in the middle, which must be normalized in the member names
    for pattern in ("../*/../Downloads", "../Downloads/../Downloads", "./../../User/Downloads"):
        cli.onecmd(f"tar -cvf {outpath.as_posix()} {pattern}")
        captured = capsys.readouterr()
        assert "No such file or directory" not in captured.err
        with tarfile.open(outpath, "r:*") as tar:
            members = sorted(tar.getnames())
        expected = ["Downloads", "Downloads/logo-konami.svg"]
        if pattern.endswith("User/Downloads"):
            expected = ["User/Downloads", "User/Downloads/logo-konami.svg"]
        assert members == expected, pattern

    # Test path traversal
    cli.onecmd(f"tar -cvf {outpath.as_posix()} c:/Users/User/Downloads/../Downloads")
    captured = capsys.readouterr()
    assert "No such file or directory" not in captured.err
    assert outpath.is_file()
    assert outpath.stat().st_size > 0
    with tarfile.open(outpath, "r:*") as tar:
        members = sorted(tar.getnames())
    assert members == ["c:/Users/User/Downloads", "c:/Users/User/Downloads/logo-konami.svg"]

    # Test . (cwd)
    cli.onecmd("cd c:/Users/User/")
    cli.onecmd(f"tar -cvf {outpath.as_posix()} .")
    captured = capsys.readouterr()
    assert "No such file or directory" not in captured.err
    assert outpath.is_file()
    assert outpath.stat().st_size > 0

    # Test absolute paths
    cli.onecmd(f"tar -cvf {outpath.as_posix()} c:/")
    captured = capsys.readouterr()
    assert "No such file or directory" not in captured.err
    assert "tar: c:/$Secure: file not found, skipping" in captured.err
    assert outpath.is_file()
    assert outpath.stat().st_size > 0


def test_target_cli_lscolors(capsys: pytest.CaptureFixture) -> None:
    """Test that we correctly format ls colors for different file types."""
    target = Target.open(absolute_path("_data/filesystems/filesystem.ext4"), apply=True)
    cli = TargetCli(target)

    cli.onecmd("ls -la --color /files/pipes")
    captured = capsys.readouterr()
    assert fs.fmt_ls_colors("so", "unix.sock") in captured.out
    assert fs.fmt_ls_colors("pi", "fifo") in captured.out
