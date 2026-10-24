"""Putting text on the macOS clipboard."""

from __future__ import annotations

from lab.command.core import Command, Effect


def copy(text: str) -> Command:
    # Through stdin, so the text is never on a command line or in dry-run output.
    return Command(("pbcopy",), Effect.WRITE, stdin=text, timeout=10)
