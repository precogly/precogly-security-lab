"""Drawing a run's events: one line per finished job, and on a terminal, a
spinner for each job still running.

No scanner reports how far through it is when it has no terminal of its own
(docs/design.md, "Remote runs"), so a running job shows a spinner and the time it has
taken, never a percentage.
"""

from __future__ import annotations

from datetime import UTC, datetime

from rich.console import Console
from rich.progress import Progress, ProgressColumn, SpinnerColumn, Task, TaskID
from rich.text import Text

from lab.events import Event


def _when(item: Event) -> datetime:
    return datetime.fromisoformat(item["at"])


def _elapsed(start: datetime, end: datetime) -> str:
    seconds = int((end - start).total_seconds())
    return f"{seconds // 60}m{seconds % 60:02d}s"


def result(item: Event) -> tuple[bool, str]:
    """Whether a finished job succeeded, and its line:
    `ok · report.json · 898 stored`."""
    if item.get("status") == "ok":
        parts = ["ok"]
        if report := item.get("report"):
            parts.append(report.rsplit("/", 1)[-1])
        if (stored := item.get("stored")) is not None:
            parts.append(f"{stored} stored")
        return True, " · ".join(parts)
    first_line = (item.get("error") or "").strip().splitlines()[:1]
    return False, " · ".join([str(item.get("status")), *first_line])


class _Elapsed(ProgressColumn):
    """Time since the job's own start event, not since this display began, so
    a run followed with `--attach` shows how long each job has really run."""

    def render(self, task: Task) -> Text:
        started: datetime = task.fields["started"]
        return Text(_elapsed(started, datetime.now(UTC)), style="progress.elapsed")


class Display:
    """Shows each event as it comes; `close` when the run is over."""

    def __init__(self, console: Console) -> None:
        self._console = console
        self._started: dict[str, datetime] = {}
        self._running: dict[str, TaskID] = {}
        self._live: Progress | None = None
        if console.is_terminal:
            self._live = Progress(
                SpinnerColumn(),
                "{task.description}",
                _Elapsed(),
                console=console,
            )
            self._live.start()

    def handle(self, item: Event) -> None:
        kind = item.get("type")
        if kind == "version":
            self._say(f"scanner box: lab at {str(item.get('lab'))[:12]}")
        elif kind == "run":
            self._say(
                f"run {item.get('run')}, Precogly at {str(item.get('precogly'))[:7]}"
            )
        elif kind == "job_started":
            job = str(item.get("job"))
            self._started[job] = _when(item)
            if self._live:
                self._running[job] = self._live.add_task(job, started=_when(item))
            else:
                self._say(f"  started  {job}")
        elif kind == "job_finished":
            job = str(item.get("job"))
            if self._live and job in self._running:
                self._live.remove_task(self._running.pop(job))
            ok, line = result(item)
            mark = "[green]✓[/]" if ok else "[red]✗[/]"
            took = _elapsed(self._started.get(job, _when(item)), _when(item))
            self._say(f"  {mark} {job:<16} {line} ({took})")
        # "failed" is not drawn: the caller reports it as the run's error.

    def _say(self, text: str) -> None:
        # Above the live spinners while they draw, so the two never interleave.
        (self._live.console if self._live else self._console).print(text)

    def close(self) -> None:
        if self._live:
            self._live.stop()
