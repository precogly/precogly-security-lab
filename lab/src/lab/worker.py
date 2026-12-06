"""`lab worker`: runs the runs people ask for in the findings app.

The app inserts a row into `run_request` and sends a NOTIFY. This process, a
systemd service on the scanner box, holds a connection to the store, claims the
oldest queued request, and starts it as the `lab-run` unit, exactly as
`lab run --remote` does from a laptop:

```text
findings app                 store                    lab worker (scanner box)
------------                 -----                    ------------------------
INSERT run_request  ---->  status queued   ---->  LISTEN wakes it, or WAKE_SECONDS
                                           <----  claim: status running, nonce
                                                  sudo systemd-run --unit lab-run
                                                    lab run --events <nonce>.jsonl
                                           <----  lab-run ends: run_id, ok, error
```

The unit's name is the lock (lab.remote), so a requested run and one started
by hand never overlap; while `lab-run` is busy, requests stay queued. The nonce
names the run's events file, so a worker that restarts mid-run finds the run
it started, waits for it, and records its outcome.

The worker does not reconnect. A lost connection raises, so systemd restarts
the service (terraform/scanner-user-data.sh.tftpl), which then resumes.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

from lab import remote, store
from lab.command import CommandError, CommandRunner
from lab.job import Findings, Job
from lab.remote import RemoteError, here

CHANNEL = "run_request"
# How long the worker sleeps without a NOTIFY before looking at the queue
# anyway, which picks up a NOTIFY sent while it was not listening. Arbitrary:
# shorter checks more often for nothing, longer leaves such a request waiting.
WAKE_SECONDS = 60.0
# How often the worker checks whether `lab-run` has ended. Arbitrary: a run
# takes minutes, and the outcome is recorded at most this late.
POLL_SECONDS = 10.0

# What the app shows for each job (`lab_job.stores`).
_STORES: dict[Findings | None, str | None] = {
    Findings.TRIVY: "package",
    Findings.TRIVY_CONFIG: "code",
    Findings.SEMGREP: "code",
    Findings.ZAP: "app",
    None: None,
}


@dataclass(frozen=True)
class Request:
    id: int
    jobs: tuple[str, ...]
    requested_by: str
    nonce: str


@dataclass(frozen=True)
class Outcome:
    """How a requested run went, read from its events file."""

    run_id: str | None
    # None when the run ended without saying, such as lab crashing.
    ok: bool | None
    error: str | None

    @property
    def status(self) -> str:
        return "failed" if self.ok is None else "finished"


def connect(runner: CommandRunner, region: str) -> psycopg.Connection[Any]:
    """Connect to the store as lab_writer, with the secret uploads use."""
    secret = store.connection(runner, region)
    # sslmode=require for the reason lab.store.upload gives. Keepalives make a
    # connection the network dropped fail, so systemd restarts the worker
    # instead of it LISTENing on a dead connection forever.
    return psycopg.connect(
        host=secret.host,
        port=secret.port,
        dbname=secret.dbname,
        user=secret.username,
        password=secret.password,
        sslmode="require",
        connect_timeout=10,
        keepalives=1,
        keepalives_idle=60,
        keepalives_interval=10,
        keepalives_count=3,
        autocommit=True,
        application_name="lab worker",
    )


def publish(conn: psycopg.Connection[Any], jobs: dict[str, Job]) -> None:
    """Make `lab_job` list these jobs and no others."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("DELETE FROM lab_job")
        cur.executemany(
            "INSERT INTO lab_job (name, stores, title, section)"
            " VALUES (%s, %s, %s, %s)",
            [
                (job.name, _STORES[job.findings], job.title or job.name, job.section)
                for job in jobs.values()
            ],
        )


def claim(conn: psycopg.Connection[Any]) -> Request | None:
    """Mark the oldest queued request running, and return it."""
    with conn.transaction():
        row = conn.execute(
            "SELECT id, jobs, requested_by FROM run_request WHERE status = 'queued'"
            " ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED"
        ).fetchone()
        if row is None:
            return None
        nonce = uuid.uuid4().hex[:12]
        conn.execute(
            "UPDATE run_request SET status = 'running', started_at = now(),"
            " nonce = %s WHERE id = %s",
            (nonce, row[0]),
        )
    return Request(id=row[0], jobs=tuple(row[1]), requested_by=row[2], nonce=nonce)


def in_progress(conn: psycopg.Connection[Any]) -> list[Request]:
    """Requests marked running, which a worker started before it restarted."""
    rows = conn.execute(
        "SELECT id, jobs, requested_by, nonce FROM run_request"
        " WHERE status = 'running' ORDER BY id"
    ).fetchall()
    return [Request(r[0], tuple(r[1]), r[2], r[3] or "") for r in rows]


def finish(conn: psycopg.Connection[Any], request: Request, outcome: Outcome) -> None:
    conn.execute(
        "UPDATE run_request SET status = %s, finished_at = now(), run_id = %s,"
        " ok = %s, error = %s WHERE id = %s",
        (outcome.status, outcome.run_id, outcome.ok, outcome.error, request.id),
    )


def outcome(events: Path) -> Outcome:
    """Read a run's outcome from the events file `lab run --events` wrote."""
    run_id: str | None = None
    ok: bool | None = None
    error: str | None = None
    lines = events.read_text().splitlines() if events.exists() else []
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            # A line cut off by a crash mid-write; the lines before it stand.
            continue
        match item.get("type"):
            case "run":
                run_id = item.get("run")
            case "run_finished":
                ok = bool(item.get("ok"))
                if item.get("stopped"):
                    error = "stopped with `lab run --remote --stop`"
            case "failed":
                ok, error = None, str(item.get("error"))
    if ok is None and error is None:
        error = f"the run ended without a result; see {remote.JOURNAL}"
    return Outcome(run_id=run_id, ok=ok, error=error)


def wait(
    conn: psycopg.Connection[Any],
    runner: CommandRunner,
    request: Request,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Wait until the request's `lab-run` has ended, then record its outcome."""
    while (unit := remote.unit(runner, here)).active and unit.nonce == request.nonce:
        sleep(POLL_SECONDS)
    result = outcome(Path(str(remote.events_file(request.nonce))))
    finish(conn, request, result)
    print(f"request {request.id}: {result.status} {result.run_id or ''}", flush=True)


def handle_queue(
    conn: psycopg.Connection[Any],
    runner: CommandRunner,
    jobs: dict[str, Job],
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Run queued requests in turn, until none is left or `lab-run` is busy."""
    while not remote.unit(runner, here).active:
        request = claim(conn)
        if request is None:
            return
        print(f"request {request.id}: {' '.join(request.jobs)}", flush=True)
        if unknown := [name for name in request.jobs if name not in jobs]:
            refused = f"the scanner box has no job {unknown}"
            finish(conn, request, Outcome(run_id=None, ok=None, error=refused))
            continue
        who = f"{request.requested_by} from the findings app"
        try:
            remote.start(runner, request.nonce, who, list(request.jobs), via=here)
        except (RemoteError, CommandError) as err:
            # A run started by hand between the check above and this start
            # holds the lock; this request fails rather than run late.
            finish(conn, request, Outcome(run_id=None, ok=None, error=str(err)))
            continue
        wait(conn, runner, request, sleep)


def serve(
    conn: psycopg.Connection[Any], runner: CommandRunner, jobs: dict[str, Job]
) -> None:
    """Publish the jobs, finish what a restart cut off, then serve the queue."""
    publish(conn, jobs)
    conn.execute(f"LISTEN {CHANNEL}")
    for request in in_progress(conn):
        wait(conn, runner, request)
    while True:
        handle_queue(conn, runner, jobs)
        for _ in conn.notifies(timeout=WAKE_SECONDS, stop_after=1):
            pass
