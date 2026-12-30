from __future__ import annotations

import re
from typing import TYPE_CHECKING

from dissect.util.ts import from_unix

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.descriptor_extensions import UserRecordDescriptorExtension
from dissect.target.helpers.record import create_extended_descriptor
from dissect.target.plugin import Plugin, alias, export, internal

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from dissect.target.helpers.fsutil import TargetPath
    from dissect.target.helpers.record import UnixUserRecord
    from dissect.target.target import Target

CommandHistoryRecord = create_extended_descriptor([UserRecordDescriptorExtension])(
    "unix/history",
    [
        ("datetime", "ts"),
        ("varint", "order"),
        ("string", "command"),
        ("string", "shell"),
        ("path", "source"),
    ],
)

RE_EXTENDED_BASH = re.compile(r"^#(?P<ts>\d{10})$")
RE_EXTENDED_ZSH = re.compile(r"^: (?P<ts>\d{10}):\d+;(?P<command>.*)$")
RE_ZSH_META = re.compile(rb"\x83(.)", re.DOTALL)
RE_FISH = re.compile(r"- cmd: (?P<command>.+?)\s+when: (?P<ts>\d+)")


class CommandHistoryPlugin(Plugin):
    """UNIX command history plugin."""

    COMMAND_HISTORY_RELATIVE_PATHS = (
        ("bash", ".bash_history"),
        ("fish", ".local/share/fish/fish_history"),
        ("mongodb", ".dbshell"),
        ("mysql", ".mysql_history"),
        ("postgresql", ".psql_history"),
        ("python", ".python_history"),
        ("sqlite", ".sqlite_history"),
        ("zsh", ".zsh_history"),
        ("zsh", ".zsh_sessions/*.history"),
        ("ash", ".ash_history"),
        ("dissect", ".dissect_history"),  # wow so meta
    )

    def __init__(self, target: Target):
        super().__init__(target)
        self._history_files = list(self._find_history_files())

    def check_compatible(self) -> None:
        if not len(self._history_files):
            raise UnsupportedPluginError("No command history found")

    def _find_history_files(self) -> list[tuple[str, TargetPath, UnixUserRecord]]:
        """Find existing history files."""
        history_files = []
        for user_details in self.target.user_details.all_with_home():
            for shell, history_relative_path in self.COMMAND_HISTORY_RELATIVE_PATHS:
                if "*" in history_relative_path:
                    history_files.extend(
                        (shell, history_path, user_details.user)
                        for history_path in user_details.home_path.glob(history_relative_path)
                        if history_path.is_file()
                    )
                else:
                    history_path = user_details.home_path.joinpath(history_relative_path)
                    if history_path.is_file():
                        history_files.append((shell, history_path, user_details.user))
        return history_files

    @alias("bashhistory")
    @export(record=CommandHistoryRecord)
    def commandhistory(self) -> Iterator[CommandHistoryRecord]:
        """Return shell history for all UNIX users.

        When using a shell, history of the used commands can be kept on the system. These are usually written to
        a hidden file named ``.$SHELL_history`` and may expose commands that were used by an adversary.
        """
        for shell, history_path, user in self._history_files:
            if shell == "zsh":
                yield from self.parse_zsh_history(history_path, user)

            elif shell == "fish":
                yield from self.parse_fish_history(history_path, user)

            else:
                yield from self.parse_generic_history(history_path, user, shell)

    @internal
    def parse_generic_history(self, file: Path, user: UnixUserRecord, shell: str) -> Iterator[CommandHistoryRecord]:
        """Parse ``bash_history`` contents.

        Regular ``.bash_history`` files contain one plain command per line.
        Extended ``.bash_history`` files look like this:

        .. code-block::

            #1648598339
            echo "this is a test"

        References:
            - http://git.savannah.gnu.org/cgit/bash.git/tree/bashhist.c
        """
        next_cmd_ts = None

        i = 0
        for line in file.open("rt", errors="replace"):
            ts = None
            line = line.strip()

            if not line:
                continue

            if line.startswith("#") and (extended_bash_match := RE_EXTENDED_BASH.match(line)):
                next_cmd_ts = from_unix(int(extended_bash_match["ts"]))
                continue

            if next_cmd_ts:
                ts = next_cmd_ts
                next_cmd_ts = None

            yield CommandHistoryRecord(
                ts=ts,
                command=line,
                order=i,
                shell=shell,
                source=file,
                _target=self.target,
                _user=user,
            )

            i += 1

    @internal
    def parse_zsh_history(self, file: Path, user: UnixUserRecord) -> Iterator[CommandHistoryRecord]:
        """Parse ``zsh_history`` contents.

        Regular ``.zsh_history`` lines are just the plain commands. Extended ``.zsh_history`` files look like this:

        .. code-block::

            : 1673860722:0;sudo apt install sl
            : :;

        Zsh writes some bytes of non-ASCII characters in an encoded ("metafied") form.

        References:
            - https://sourceforge.net/p/zsh/code/ci/master/tree/Src/hist.c
            - https://sourceforge.net/p/zsh/code/ci/master/tree/Src/utils.c
        """
        i = 0
        for raw_line in file.open("rb"):
            line = decode_zsh_line(raw_line).strip()

            if not line or line == ": :;":
                continue

            if line.startswith(":") and (extended_zsh_match := RE_EXTENDED_ZSH.match(line)):
                ts = from_unix(int(extended_zsh_match["ts"]))
                command = extended_zsh_match["command"]
            else:
                ts = None
                command = line

            yield CommandHistoryRecord(
                ts=ts,
                command=command,
                order=i,
                shell="zsh",
                source=file,
                _target=self.target,
                _user=user,
            )

            i += 1

    @internal
    def parse_fish_history(self, history_file: TargetPath, user: UnixUserRecord) -> Iterator[CommandHistoryRecord]:
        """Parses the history file of the fish shell.

        The fish history file is formatted as pseudo-YAML. An example of such a file:

        .. code-block::

            - cmd: ls
            when: 1688642435
            - cmd: cd home/
            when: 1688642441
            paths:
                - home/
            - cmd: echo "test: test"
            when: 1688986629

        Note that the last ``- cmd: echo "test: test"`` is not valid YAML,
        which is why we cannot safely use the Python yaml module.

        References:
            - https://github.com/fish-shell/fish-shell/blob/master/src/history.cpp
        """
        with history_file.open("r") as h_file:
            history_data = h_file.read()

        for i, (command, ts) in enumerate(RE_FISH.findall(history_data)):
            yield CommandHistoryRecord(
                ts=from_unix(int(ts)),
                command=command,
                order=i,
                shell="fish",
                source=history_file,
                _target=self.target,
                _user=user,
            )


def decode_zsh_line(line: bytes) -> str:
    """Decode a line of a zsh history file.

    Zsh "metafies" the null byte and the bytes ``0x83`` to ``0xa2``: it writes ``0x83`` followed by the byte XOR 32.
    The result is never valid UTF-8, so a line that is valid UTF-8 was written by something else and is kept as it is.
    """
    try:
        return line.decode()
    except UnicodeDecodeError:
        return RE_ZSH_META.sub(lambda match: bytes([match[1][0] ^ 32]), line).decode(errors="replace")
