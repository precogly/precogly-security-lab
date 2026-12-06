"""Every external effect lab has, and the runners that perform them.

Every process lab starts is a `Command`, which says whether it only reads
(`Effect.READ`) or changes files, containers, images, the lab-run unit or the
findings store (`Effect.WRITE`). `DryRunRunner` performs the reads and prints
the writes, so `--dry-run` sees the real SHA and target address without
building or running anything.
"""

from lab.command.effect import CommandError, CommandTimeout, Effect
from lab.command.process import Command, Result
from lab.command.runners import CommandRunner, DryRunRunner, LiveRunner

__all__ = [
    "Command",
    "CommandError",
    "CommandRunner",
    "CommandTimeout",
    "DryRunRunner",
    "Effect",
    "LiveRunner",
    "Result",
]
