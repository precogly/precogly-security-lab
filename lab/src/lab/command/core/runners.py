"""The runners that perform effects: live, or as a dry run."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Generator
from typing import Protocol, TextIO

from lab.command.core.effect import CommandError, CommandTimeout, Effect
from lab.command.core.process import Command, Result


class CommandRunner(Protocol):
    def run(self, command: Command) -> Result: ...

    # A generator, not just an iterator: closing it stops the command.
    def stream(self, command: Command) -> Generator[str]: ...


def _argv(command: Command) -> tuple[str, ...]:
    """The argv to execute: `argv[0]` from `search` when it is not on PATH."""
    argv = command.argv
    if command.search and shutil.which(argv[0]) is None:
        found = next((p for p in command.search if p.is_file()), None)
        if found:
            argv = (str(found), *argv[1:])
    return argv


def _not_installed(command: Command) -> CommandError:
    hint = f"; {command.install_hint}" if command.install_hint else ""
    return CommandError(command, f"{command.argv[0]}: not installed{hint}")


class LiveRunner:
    """Runs every command."""

    def stream(self, command: Command) -> Generator[str]:
        """Yield stdout a line at a time, as the command writes it.

        Closing the iterator early kills the command; that is how a follower
        stops. Otherwise a non-zero exit raises, with stderr, as `run` does.
        """
        with tempfile.TemporaryFile("w+") as stderr:
            try:
                process = subprocess.Popen(
                    _argv(command),
                    env={**os.environ, **command.env},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                    text=True,
                )
            except FileNotFoundError:
                raise _not_installed(command) from None
            assert process.stdout is not None, "stdout=PIPE gives a pipe"
            try:
                yield from process.stdout
            finally:
                # Closed early, or the caller raised: stop the command.
                if process.poll() is None:
                    process.kill()
                process.wait()
            stderr.seek(0)
            if command.check and process.returncode != 0:
                problem = f"exited {process.returncode}"
                raise CommandError(command, problem, stderr.read())

    def run(self, command: Command) -> Result:
        env = {**os.environ, **command.env}
        argv = _argv(command)
        try:
            if command.output is not None:
                command.output.parent.mkdir(parents=True, exist_ok=True)
                with command.output.open("ab") as log:
                    done = subprocess.run(
                        argv,
                        env=env,
                        input=command.stdin.encode() if command.stdin else None,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        timeout=command.timeout,
                        check=False,
                    )
                result = Result(done.returncode, "", "")
            else:
                captured = subprocess.run(
                    argv,
                    env=env,
                    input=command.stdin,
                    capture_output=True,
                    text=True,
                    timeout=command.timeout,
                    check=False,
                )
                result = Result(captured.returncode, captured.stdout, captured.stderr)
        except FileNotFoundError:
            raise _not_installed(command) from None
        except subprocess.TimeoutExpired:
            raise CommandTimeout(
                command, f"timed out after {command.timeout}s"
            ) from None

        if command.check and result.returncode != 0:
            where = f"; see {command.output}" if command.output else ""
            problem = f"exited {result.returncode}{where}"
            raise CommandError(command, problem, result.stderr)
        return result


class DryRunRunner:
    """Performs reads through `inner`; prints writes and performs nothing else."""

    def __init__(self, inner: CommandRunner, out: TextIO = sys.stdout) -> None:
        self._inner = inner
        self._out = out

    def run(self, command: Command) -> Result:
        if command.effect is Effect.READ and command.dry_run is None:
            return self._inner.run(command)
        verb = "would run" if command.effect is Effect.WRITE else "would assume"
        print(f"{verb}: {command.display()}", file=self._out)
        return command.dry_run or Result(0, "", "")

    def stream(self, command: Command) -> Generator[str]:
        if command.effect is Effect.READ:
            yield from self._inner.stream(command)
        else:
            print(f"would run: {command.display()}", file=self._out)
