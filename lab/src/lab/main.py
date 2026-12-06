"""The `lab` command: list jobs and run them against the lab's Precogly."""

from __future__ import annotations

import getpass
import socket
import sys
import uuid
import webbrowser
from datetime import UTC, datetime
from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from lab import remote
from lab.command import (
    CommandError,
    CommandRunner,
    DryRunRunner,
    LiveRunner,
    tailscale,
)
from lab.events import VERSION, EventLog, event, lab_commit
from lab.job import Job, JobError, load_jobs
from lab.progress import Display
from lab.remote import RemoteError
from lab.run import (
    ROOT,
    Status,
    Stopped,
    execute,
    stop_on_sigterm,
)
from lab.target import TargetError, load_target

# The only target until a second exists, so `lab run` takes no --target.
TARGET = "pentest"
STOPPED_MESSAGE = (
    "stopped by `lab run --remote --stop`; the job running then left no report"
)

app = typer.Typer(
    help="Run scan jobs against the lab's Precogly instance.",
    no_args_is_help=True,
    add_completion=False,
    # A traceback's locals can hold a job's secrets; never print them.
    pretty_exceptions_show_locals=False,
)


def _definitions(kind: str) -> Path:
    return Path(str(files("lab") / kind))


def _select(jobs: dict[str, Job], names: list[str], everything: bool) -> list[Job]:
    if everything == bool(names):
        raise JobError("name the jobs to run, or pass --all, not both")
    if everything:
        return list(jobs.values())
    if unknown := [n for n in names if n not in jobs]:
        raise JobError(f"no job named {unknown}; `lab jobs` lists them")
    return [jobs[n] for n in names]


@app.command("jobs")
def list_jobs() -> None:
    """List jobs, and fail on any that do not load."""
    for job in load_jobs(_definitions("jobs")).values():
        inputs = ", ".join(sorted(job.inputs)) or "-"
        print(f"{job.name:<18} {job.report:<18} {inputs:<16} {job.image}")


class Box(StrEnum):
    """What `lab open` opens. `precogly` is an alias: the machine is `pentest`."""

    PENTEST = "pentest"
    PRECOGLY = "precogly"


def _box_urls(runner: CommandRunner) -> dict[str, str]:
    tailnet = tailscale.tailnet_suffix(runner)
    target = load_target(_definitions("targets") / f"{TARGET}.toml")
    return {"pentest": target.url(tailnet)}


@app.command("open")
def open_box(
    box: Annotated[
        Box | None, typer.Argument(help="The box to open; none lists them.")
    ] = None,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", "-n", help="Print the URL; open nothing.")
    ] = False,
) -> None:
    """Open Precogly in the browser, or print its URL."""
    runner = LiveRunner()
    urls = _box_urls(runner)
    if box is None:
        for name, url in urls.items():
            print(f"{name:<12} {url}")
        return
    url = urls["pentest" if box is Box.PRECOGLY else box.value]
    if no_browser:
        print(url)
        return
    if not webbrowser.open(url):
        print(f"lab: no browser to open; the URL is {url}", file=sys.stderr)
        raise typer.Exit(1)


@app.command()
def run(
    names: Annotated[
        list[str] | None, typer.Argument(metavar="JOB...", help="Jobs to run, by name.")
    ] = None,
    everything: Annotated[bool, typer.Option("--all", help="Run every job.")] = False,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Read the real tailnet, address and commit; print every change; "
            "make none.",
        ),
    ] = False,
    remote_run: Annotated[
        bool,
        typer.Option(
            "--remote", help="Run on the scanner box from here, and follow it."
        ),
    ] = False,
    attach: Annotated[
        bool,
        typer.Option("--attach", help="Follow the scanner box's run in progress."),
    ] = False,
    stop_run: Annotated[
        bool,
        typer.Option(
            "--stop", help="Stop the scanner box's run in progress, and clean up."
        ),
    ] = False,
    events_to: Annotated[
        Path | None,
        typer.Option("--events", help="Append the run's events to this file."),
    ] = None,
) -> None:
    """Run jobs; each report stays in the run's directory where it ran."""
    if stop_run:
        if names or everything or attach or dry_run:
            raise JobError("--stop stops the run in progress; it takes nothing else")
        _remote_stop()
        return
    if remote_run or attach:
        if dry_run:
            raise JobError(
                f"--dry-run runs on the scanner box: ssh {remote.SCANNER} "
                "lab run <job>... --dry-run"
            )
        _remote(names or [], everything, attach)
        return
    # Only the scanner box's first boot creates the run root. Anywhere else, say
    # where runs go instead of failing on the first mkdir.
    if not dry_run and not ROOT.is_dir():
        raise JobError(
            f"lab run runs on the scanner box, which has {ROOT}; from here, use "
            "`lab run --remote <job>...`, or --dry-run to see what a run would do"
        )

    now = datetime.now(UTC)
    log = EventLog(events_to) if events_to else None
    if log:
        log(event("version", now, events=VERSION, lab=lab_commit()))
    stop_on_sigterm()
    try:
        selected = _select(load_jobs(_definitions("jobs")), names or [], everything)
        target = load_target(_definitions("targets") / f"{TARGET}.toml")
        runner: CommandRunner = LiveRunner()
        if dry_run:
            runner = DryRunRunner(runner)
        rid, outcomes = execute(
            selected, target, runner, now=now, on_event=log or (lambda _: None)
        )
    except Stopped:
        # Stopped between jobs leaves no last event; after run_finished, a
        # follower has already stopped reading, so a second one is harmless.
        if log:
            log(event("failed", datetime.now(UTC), error=STOPPED_MESSAGE))
        raise
    except Exception as err:
        # A follower would otherwise wait for jobs that will never start.
        if log:
            log(event("failed", datetime.now(UTC), error=str(err)))
        raise
    finally:
        if log:
            log.close()
    if dry_run:
        # The outcomes are what the dry run assumed, not results.
        print(f"dry run {rid}: nothing was changed")
        return
    for outcome in outcomes:
        print(f"{outcome.job:<18} {outcome.status:<16} {outcome.report or ''}")
        if outcome.error:
            print(f"  {outcome.error}", file=sys.stderr)
    print(f"run {rid}")
    if not all(o.status is Status.OK for o in outcomes):
        raise typer.Exit(1)


def _remote_stop() -> None:
    """Stop the scanner box's run, then report anything it left behind."""
    runner = LiveRunner()
    stopped = remote.stop(runner)
    print(f"lab: stopped {stopped.description}, running since {stopped.since}")
    if left := remote.leftovers(runner):
        print("lab: left on the scanner box after the stop:", file=sys.stderr)
        for item in left:
            print(f"  {item}", file=sys.stderr)
        raise typer.Exit(1)
    print("lab: nothing left behind")


def _remote(names: list[str], everything: bool, attach: bool) -> None:
    """Start a run on the scanner box, or attach to one, and follow it."""
    runner = LiveRunner()
    local = load_jobs(_definitions("jobs"))

    running = remote.unit(runner)
    if attach:
        if names or everything:
            raise JobError("--attach follows the run in progress; it takes no jobs")
        if not running.active or running.nonce is None:
            raise RemoteError("no run is in progress on the scanner box")
    else:
        if everything == bool(names):
            raise JobError("name the jobs to run, or pass --all, not both")
        if running.active:
            raise remote.busy(running)
        # The box decides what runs; a name only this lab lacks is the box's to
        # judge, so it is a warning.
        if unknown := [n for n in names if n not in local]:
            print(
                f"lab: this lab has no job {unknown}; the box decides", file=sys.stderr
            )
        nonce = uuid.uuid4().hex[:12]
        who = f"{getpass.getuser()}@{socket.gethostname().split('.')[0]}"
        running = remote.start(runner, nonce, who, ["--all"] if everything else names)
    assert running.nonce is not None, "start and attach both name the events file"

    display = Display(Console(stderr=True))
    ok = False
    try:
        for item in remote.follow(runner, running.nonce, running.main_pid):
            display.handle(item)
            if item["type"] == "run":
                ran = list(item.get("jobs") or [])
                if everything and set(ran) != set(local):
                    print(
                        "lab: the box's jobs differ from this lab's: "
                        f"{sorted(set(ran) ^ set(local))}",
                        file=sys.stderr,
                    )
            elif item["type"] == "run_finished":
                ok = bool(item.get("ok"))
                if item.get("stopped"):
                    print(f"lab: {STOPPED_MESSAGE}", file=sys.stderr)
            elif item["type"] == "failed":
                raise RemoteError(f"the run failed: {item.get('error')}")
    except KeyboardInterrupt:
        display.close()
        print(
            f"lab: detached; the run continues. attach with: {remote.ATTACH}",
            file=sys.stderr,
        )
        raise typer.Exit(130) from None
    finally:
        display.close()

    if not ok:
        raise typer.Exit(1)


def main(argv: list[str] | None = None) -> int:
    try:
        app(args=argv, prog_name="lab")
    except SystemExit as done:
        return done.code if isinstance(done.code, int) else 0
    except Stopped:
        print(f"lab: {STOPPED_MESSAGE}", file=sys.stderr)
        # 128 + SIGTERM, as a shell reports a process SIGTERM ended.
        return 143
    except (JobError, TargetError, CommandError, RemoteError) as err:
        print(f"lab: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
