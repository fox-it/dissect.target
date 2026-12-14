from __future__ import annotations

import contextlib
import json
import re
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, PropertyMock, patch

import pytest

from dissect.target.plugin import FunctionDescriptor, Plugin, PluginRegistry, arg, export
from dissect.target.tools.query import main as target_query
from tests._utils import absolute_path

if TYPE_CHECKING:
    from pathlib import Path

    from dissect.target.target import Target


def test_list(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-query", "--list"])

        with pytest.raises(SystemExit):
            target_query()

        out, _ = capsys.readouterr()

        assert out.startswith("Available plugins:")
        assert "Failed to load:\n    None\n\nAvailable loaders:\n" in out


@pytest.mark.parametrize(
    ("target_fixture"),
    [
        "target_win_users",
        "target_unix_users",
        "target_linux_users",
        "target_macos_users",
    ],
)
def test_list_target(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    request: pytest.FixtureRequest,
    target_fixture: str,
) -> None:
    """Tests whether ``--list`` and ``--list *`` on a target returns the same results."""
    args = ["target-query", "mock/path", "--list"]

    target: Target = request.getfixturevalue(target_fixture)

    def _run_query(args: list[str], target: Target) -> tuple[bytes, bytes]:
        with monkeypatch.context() as m:
            m.setattr("sys.argv", args)

            # Patch the target that gets opened.
            with patch("dissect.target.target.Target.open_all", return_value=[target]), contextlib.suppress(SystemExit):
                target_query()

            return capsys.readouterr()

    stdout_1, stderr_1 = _run_query(args, target)
    stdout_2, stderr_2 = _run_query([*args, "*"], target)

    assert stdout_1 == stdout_2
    assert stderr_1 == stderr_2


@pytest.mark.parametrize(
    ("given_funcs", "expected_invalid_funcs"),
    [
        (
            ["foo"],
            ["foo"],
        ),
        (
            ["bar", "version"],
            ["bar"],
        ),
        (
            ["version", "foo", "wireguard.config", "bar", "apps.webserver.iis*"],
            ["bar", "foo"],
        ),
        (
            ["apps.browser.*.downloads", "bar", "version", "foo"],
            ["bar", "foo"],
        ),
        (
            ["apps.webserver.iis.doesnt.exist", "apps.webserver.apache.access"],
            ["apps.webserver.iis.doesnt.exist"],
        ),
    ],
)
def test_invalid_functions(
    given_funcs: list[str],
    expected_invalid_funcs: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            ["target-query", "-f", ",".join(given_funcs), str(absolute_path("_data/loaders/tar/test-archive.tar.gz"))],
        )

        with pytest.raises(SystemExit):
            target_query()
        _, err = capsys.readouterr()

        assert "target-query: error: argument -f/--function contains invalid plugin(s):" in err

        # Workaround for https://github.com/fox-it/dissect.target/issues/266
        RE_ERR = re.compile(r"contains invalid plugin\(s\)\: (?P<funcs>.*?)\n$")
        match = RE_ERR.search(err).groupdict()

        invalid_funcs = [i.strip() for i in match["funcs"].split(",")]
        invalid_funcs.sort()

        assert invalid_funcs == expected_invalid_funcs


@pytest.mark.parametrize(
    ("given_funcs", "expected_invalid_funcs"),
    [
        (
            ["foo"],
            ["foo"],
        ),
        (
            ["bar", "version"],
            ["bar"],
        ),
        (
            ["version", "foo", "wireguard.config", "bar", "apps.webserver.iis*"],
            ["bar", "foo"],
        ),
        (
            ["apps.browser.*.downloads", "bar", "version", "foo"],
            ["bar", "foo"],
        ),
        (
            ["apps.webserver.iis.doesnt.exist", "apps.webserver.apache.access"],
            ["apps.webserver.iis.doesnt.exist"],
        ),
    ],
)
def test_invalid_excluded_functions(
    given_funcs: list[str],
    expected_invalid_funcs: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-f",
                "hostname",
                "-xf",
                ",".join(given_funcs),
                str(absolute_path("_data/loaders/tar/test-archive.tar.gz")),
            ],
        )

        with pytest.raises(SystemExit):
            target_query()
        _, err = capsys.readouterr()

        assert "target-query: error: argument -xf/--excluded-functions contains invalid plugin(s):" in err

        # Workaround for https://github.com/fox-it/dissect.target/issues/266
        RE_ERR = re.compile(r"contains invalid plugin\(s\)\: (?P<funcs>.*?)\n$")
        match = RE_ERR.search(err).groupdict()

        invalid_funcs = [i.strip() for i in match["funcs"].split(",")]
        invalid_funcs.sort()

        assert invalid_funcs == expected_invalid_funcs


def test_unsupported_plugin_log(caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            ["target-query", "-f", "regf", str(absolute_path("_data/loaders/tar/test-archive.tar.gz"))],
        )

        target_query()

        assert "Unsupported plugin for regf: Registry plugin not loaded" in caplog.text


def mock_find_functions(patterns: str, *args, **kwargs) -> tuple[list[FunctionDescriptor], set[str]]:
    plugins = [
        FunctionDescriptor(
            name=pattern,
            namespace=None,
            path=pattern,
            exported=True,
            internal=False,
            findable=True,
            alias=False,
            output="record",
            method_name=pattern,
            module=pattern,
            qualname=pattern.capitalize(),
        )
        for pattern in patterns.split(",")
    ]

    return (plugins, set())


def mock_execute_function(
    target: Target,
    func: FunctionDescriptor,
    arguments: list[str] | None = None,
) -> tuple[str, Any, list[str]]:
    return (func.output, func.name)


@patch("dissect.target.plugin.PLUGINS", new_callable=PluginRegistry)
def test_filtered_functions(mock_plugins: PluginRegistry, monkeypatch: pytest.MonkeyPatch) -> None:
    class MockQueryArgsPlugin(Plugin):
        def check_compatible(self) -> None:
            pass

        @export(output="none")
        @arg("-j", "--json", action="store_true")
        @arg("--compact", action="store_true")
        def mock_function(self, json: bool, compact: bool) -> None:
            pass

    def mock_query_plugin_args() -> list[tuple[list[str], dict[str, Any]]]:
        return getattr(MockQueryArgsPlugin(MagicMock()).mock_function, "__args__", [])

    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-f",
                "foo,bar,bla,foo",
                "-xf",
                "bla",
                str(absolute_path("_data/loaders/tar/test-archive.tar.gz")),
            ],
        )

        with (
            patch.object(
                FunctionDescriptor,
                "args",
                new_callable=PropertyMock,
                side_effect=mock_query_plugin_args,
            ),
            patch(
                "dissect.target.tools.utils.cli.find_functions",
                autospec=True,
                side_effect=mock_find_functions,
            ),
            patch(
                "dissect.target.tools.query.execute_function_on_target",
                autospec=True,
                side_effect=mock_execute_function,
            ) as mock_execute,
            patch(
                "dissect.target.tools.query.record_output",
                autospec=True,
            ),
        ):
            target_query()

            assert len(mock_execute.mock_calls) == 2

            executed_func_names = set()
            for call in mock_execute.mock_calls:
                executed_func_names.add(call.args[1].name)
            assert executed_func_names == {"foo", "bar"}


def test_dry_run(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    target_file = str(absolute_path("_data/loaders/tar/test-archive.tar.gz"))

    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            ["target-query", "-f", "general.*", "--dry-run", target_file],
        )

        target_query()
        out, _ = capsys.readouterr()

        assert out == (f"Dry run on: <Target {target_file}>\n  execute: osinfo (general.osinfo.osinfo)\n")


def test_list_json(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test if target-query --list --json output is formatted as we expect it to be."""
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-query", "-l", "-j"])
        with pytest.raises(SystemExit):
            target_query()
        out, _ = capsys.readouterr()

    try:
        output = json.loads(out)
    except json.JSONDecodeError:
        pytest.fail("Could not decode JSON output of 'target-query --list --json'")

    # test the generic structure of the returned dictionary.
    assert isinstance(output, dict), "Could not load JSON output of 'target-query --list --json'"
    assert output["plugins"], "Expected a dictionary of plugins"
    assert output["loaders"], "Expected a dictionary of loaders"
    assert len(output["plugins"]["loaded"]) > 200, "Expected more loaded plugins"
    assert not output["plugins"].get("failed"), "Some plugin(s) failed to initialize"

    def get_plugin(plugins: list[dict], needle: str) -> dict | bool:
        match = [p for p in plugins["plugins"]["loaded"] if p["name"] == needle]
        return match[0] if match else False

    # general plugin
    users_plugin = get_plugin(output, "users")
    assert users_plugin == {
        "name": "users",
        "description": "Return the users available in the target.",
        "output": "record",
        "arguments": [],
        "alias": False,
        "path": "os.default._os.users",
    }

    # namespaced plugin
    plocate_plugin = get_plugin(output, "plocate.locate")
    assert plocate_plugin == {
        "name": "plocate.locate",
        "description": "Yield file and directory names from the plocate.db.",
        "output": "record",
        "arguments": [],
        "alias": False,
        "path": "os.unix.locate.plocate.locate",
    }

    # regular plugin
    sam_plugin = get_plugin(output, "sam")
    assert sam_plugin == {
        "name": "sam",
        "description": "Dump SAM entries.",
        "output": "record",
        "arguments": [],
        "alias": False,
        "path": "os.windows.sam.sam",
    }

    # plugin with arguments
    docker_plugin = get_plugin(output, "docker.logs")
    assert docker_plugin == {
        "name": "docker.logs",
        "output": "record",
        "description": "Returns log files (stdout/stderr) from Docker containers.",
        "arguments": [
            {
                "name": "--raw-messages",
                "type": "bool",
                "help": "preserve ANSI escape sequences and trailing newlines from log messages",
                "default": False,
                "required": False,
            },
            {
                "name": "--remove-backspaces",
                "type": "bool",
                "help": "alter messages by removing ASCII backspaces and the corresponding characters",
                "default": False,
                "required": False,
            },
        ],
        "path": "apps.container.docker.logs",
        "alias": False,
    }


def test_list_json_target_filter(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test if target-query --list "*" --json <target> returns functions we expect it to."""
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-l=*",
                str(absolute_path("_data/loaders/containerimage/alpine-docker.tar")),
                "-j",
            ],
        )
        with pytest.raises(SystemExit, check=lambda r: r.code == 0):
            target_query()
        out, _ = capsys.readouterr()

    output = json.loads(out)

    # test the generic structure of the returned dictionary.
    assert isinstance(output, dict), "Could not load JSON output of 'target-query --list --json'"
    assert output["plugins"], "Expected a dictionary of plugins"
    assert not output.get("loaders"), "Did not expect a dictionary of loaders"
    assert not output["plugins"].get("failed"), "Some plugin(s) failed to initialize"

    def get_plugin(plugins: list[dict], name: str) -> dict | bool:
        match = [p for p in plugins["plugins"]["loaded"] if p["name"] == name]
        return match[0] if match else False

    # general plugin
    users_plugin = get_plugin(output, "users")
    assert isinstance(users_plugin, dict)

    assert users_plugin == {
        "path": "os.unix.linux._os.users",
        "name": "users",
        "description": "Yield unix user records from passwd files or syslog session logins.",
        "output": "record",
        "arguments": [
            {
                "name": "--sessions",
                "help": "Parse syslog for recent user sessions",
                "default": False,
                "required": False,
                "type": "bool",
            }
        ],
        "alias": False,
    }


def test_record_stream_write_exception_handling(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test if we correctly print the function name of the iterator that failed to iterate."""
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            ["target-query", "-f", "users,walkfs", str(absolute_path("_data/loaders/tar/test-archive.tar.gz"))],
        )

        with patch("dissect.target.tools.query.record_output", return_value=None):
            target_query()

    assert "Exception occurred while processing output of WalkFsPlugin.walkfs:" in caplog.text


@patch("dissect.target.plugin.PLUGINS", new_callable=PluginRegistry)
def test_arguments_passed_correctly(
    mock_plugins: PluginRegistry, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    class MockPlugin(Plugin):
        def check_compatible(self) -> None:
            pass

        @export(output="none")
        @arg("-j", "--json", action="store_true")
        @arg("--compact", action="store_true")
        def mock_function(self, json: bool, compact: bool) -> None:
            """Mock function to test argument passing."""
            assert json is True
            assert compact is True

    def mock_query_plugin_args() -> list[tuple[list[str], dict[str, Any]]]:
        return getattr(MockPlugin(MagicMock()).mock_function, "__args__", [])

    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-fmock",
                str(absolute_path("_data/loaders/tar/test-archive.tar.gz")),
                "--compact",
                "--json",
            ],
        )

        with (
            patch.object(
                FunctionDescriptor,
                "args",
                new_callable=PropertyMock,
                side_effect=mock_query_plugin_args,
            ),
            patch(
                "dissect.target.tools.utils.cli.find_functions",
                autospec=True,
                side_effect=mock_find_functions,
            ),
            patch(
                "dissect.target.target.Target.get_function",
                autospec=True,
                side_effect=lambda self, _: (MockPlugin(self), MockPlugin(self).mock_function),
            ),
        ):
            target_query()

        assert "Exception while executing function mock" not in caplog.text


def test_mixed_namespace_and_regular_regression(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test for regression where executing a namespace and a regular plugin at the same time caused issues."""
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-f",
                "example_record,example_namespace",
                str(absolute_path("_data/loaders/tar/test-archive.tar.gz")),
                "-s",
            ],
        )

        target_query()
        out, _ = capsys.readouterr()

    assert (
        "<example/descriptor hostname=None domain=None field_a='example' field_b='record'>\n"
        "<example/descriptor hostname=None domain=None field_a='namespace_example' field_b='record'>\n"
    ) in out


def test_direct_mode(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that the cim plugin works in direct insensitive mode."""
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-f",
                "cim",
                str(absolute_path("_data/plugins/os/windows/cim/default-namespace")),
                "--direct",
                "-s",
            ],
        )

        target_query()
        out, _ = capsys.readouterr()
    assert len(out.splitlines()) == 3


def test_plugin_argument_handling(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test argument handling of target-query for a plugin with arguments."""
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-q",
                "-s",  # output as text records
                "-f",
                "walkfs",
                "--walkfs-path",
                "/path/to/symlink",
                str(absolute_path("_data/filesystems/filesystem.ext4")),
            ],
        )

        target_query()

    out, _err = capsys.readouterr()

    # We expect these two inodes in /path/to/symlink
    assert "ino=14" in out
    assert "ino=16" in out
    assert len(out.splitlines()) == 2


def test_plugin_argument_unknown(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that unknown plugin arguments are caught and logged."""
    with monkeypatch.context() as m:
        m.setattr(
            "sys.argv",
            [
                "target-query",
                "-q",
                "-s",  # output as text records
                "-f",
                "walkfs,yara",
                "--some-unknown-arg=/usr/local/bin",
                "--rules",
                str(absolute_path("tests/_data/plugins/filesystem/yara/rule-dir/rule.yar")),
                str(absolute_path("_data/filesystems/filesystem.ext4")),
            ],
        )

        with pytest.raises(SystemExit):
            target_query()

    _, err = capsys.readouterr()
    assert "error: unrecognized arguments: --some-unknown-arg" in err


@pytest.mark.parametrize("help_flag", ["-h", "--help"])
def test_plugin_help_required_argument(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch, help_flag: str
) -> None:
    """Test that help is shown for a plugin with a required argument."""
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-query", "-f", "yara", help_flag])

        with pytest.raises(SystemExit) as exc_info:
            target_query()

    out, err = capsys.readouterr()
    assert exc_info.value.code == 0
    assert "usage: target-query -f yara" in out
    assert "--rules" in out
    assert "arguments are required" not in err


def test_plugin_help_multiple_functions(capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test that help is shown for the first function when multiple functions are requested."""
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-query", "-f", "walkfs,yara", "-h"])

        with pytest.raises(SystemExit) as exc_info:
            target_query()

    out, _ = capsys.readouterr()
    assert exc_info.value.code == 0
    assert "usage: target-query -f walkfs" in out


def test_plugin_help_plugin_path(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Test that help is shown for a plugin with a required argument loaded using ``--plugin-path``."""
    plugin_source = """
from dissect.target.plugin import Plugin, arg, export


class HelpPlugin(Plugin):
    def check_compatible(self) -> None:
        pass

    @export(output="none")
    @arg("--req", required=True)
    def myfunc(self, req: str) -> None:
        pass
"""
    (tmp_path / "helpplugin.py").write_text(plugin_source)

    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["target-query", "--plugin-path", str(tmp_path), "-f", "myfunc", "-h"])

        with pytest.raises(SystemExit) as exc_info:
            target_query()

    out, err = capsys.readouterr()
    assert exc_info.value.code == 0
    assert "--req" in out
    assert "arguments are required" not in err
