"""External effects, and the runners that perform them.

Every process lab starts is a `Command`, which says whether it only reads
(`Effect.READ`) or changes something (`Effect.WRITE`). `DryRunRunner` performs
the reads and prints the writes, so `--dry-run` sees the real SHA and target
address without building or running anything.
"""

from lab.command.core.effect import CommandError, CommandTimeout, Effect
from lab.command.core.process import Command, Result
from lab.command.core.runners import CommandRunner, DryRunRunner, LiveRunner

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
