"""A runner for tests: records every effect, performs none."""

from __future__ import annotations

from collections.abc import Generator

from lab.command.core import Command, CommandError, CommandTimeout, Result


class FakeRunner:
    """Answers commands from scripted results.

    Commands match by argv prefix, and the longest matching prefix wins, so a
    test can script `docker` broadly and `docker image inspect` specifically.
    Anything unscripted succeeds with no output.
    """

    def __init__(self) -> None:
        self.commands: list[Command] = []
        self._results: dict[tuple[str, ...], Result | None] = {}
        self._streams: dict[tuple[str, ...], tuple[list[str], int]] = {}

    def on(self, *prefix: str, stdout: str = "", returncode: int = 0) -> None:
        self._results[prefix] = Result(returncode, stdout, "")

    def times_out(self, *prefix: str) -> None:
        """Commands matching `prefix` raise CommandTimeout."""
        self._results[prefix] = None

    def streams(self, *prefix: str, lines: list[str], returncode: int = 0) -> None:
        """`stream` of a command matching `prefix` yields `lines`, then exits."""
        self._streams[prefix] = (lines, returncode)

    def run(self, command: Command) -> Result:
        self.commands.append(command)
        matches = [p for p in self._results if command.argv[: len(p)] == p]
        result = self._results[max(matches, key=len)] if matches else Result(0, "", "")
        if result is None:
            raise CommandTimeout(command, f"timed out after {command.timeout}s")
        if command.check and result.returncode != 0:
            raise CommandError(command, f"exited {result.returncode}", result.stderr)
        return result

    def stream(self, command: Command) -> Generator[str]:
        self.commands.append(command)
        matches = [p for p in self._streams if command.argv[: len(p)] == p]
        lines, returncode = self._streams[max(matches, key=len)] if matches else ([], 0)
        yield from (f"{line}\n" for line in lines)
        if command.check and returncode != 0:
            raise CommandError(command, f"exited {returncode}")

    def argvs(self) -> list[tuple[str, ...]]:
        return [command.argv for command in self.commands]
