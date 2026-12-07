"""`lab worker`: claiming requests, starting them as `lab-run`, and outcomes.

The database tests are skipped unless FINDINGS_TEST_DB names the store's
container, as for test_store.py, and FINDINGS_TEST_DSN is a libpq URL for
lab_writer on it, such as postgresql://lab_writer:writer@127.0.0.1:55432/findings
after `ALTER ROLE lab_writer PASSWORD 'writer'`. Requests are inserted as
lab_reader with the password `reader`, as the app's tests set it.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Generator
from dataclasses import replace
from pathlib import Path
from typing import Any

import psycopg
import pytest

from lab import remote, worker
from lab.command import Command, Result
from lab.job import Findings, Job
from lab.worker import Outcome, Request

CONTAINER = os.environ.get("FINDINGS_TEST_DB")
DSN = os.environ.get("FINDINGS_TEST_DSN")
needs_db = pytest.mark.skipif(
    not (CONTAINER and DSN), reason="FINDINGS_TEST_DB and FINDINGS_TEST_DSN not set"
)


def job(name: str, findings: Findings | None = None) -> Job:
    return Job(
        name=name,
        image="example/tool:1.0",
        command=("scan",),
        report="report.json",
        scans_image=None,
        inputs=frozenset(),
        assets=None,
        secrets=(),
        timeout_seconds=60,
        out_mount="/out",
        findings=findings,
    )


JOBS = {j.name: j for j in (job("semgrep", Findings.SEMGREP), job("zap-baseline"))}


class Box:
    """The scanner box's `lab-run` unit: inactive until `systemd-run` starts it.

    The test's `sleep` stands in for the run: it writes the events file the
    run would and ends the unit.
    """

    def __init__(self, events: list[dict[str, Any]], busy: bool = False) -> None:
        self.commands: list[Command] = []
        self.active = busy
        self.nonce = "byhand" if busy else ""
        self.events = events

    def run(self, command: Command) -> Result:
        self.commands.append(command)
        if command.argv[:2] == ("systemctl", "show"):
            state = "active" if self.active else "inactive"
            return Result(
                0,
                f"ActiveState={state}\nDescription=lab-run {self.nonce} started by x\n"
                "ActiveEnterTimestamp=now\nMainPID=42\n",
                "",
            )
        if "systemd-run" in command.argv:
            description = next(a for a in command.argv if a.startswith("--description"))
            self.nonce = description.split()[1]
            self.active = True
        return Result(0, "", "")

    def stream(self, command: Command) -> Generator[str]:
        raise AssertionError("the worker never streams")

    def sleep(self, _: float) -> None:
        path = Path(str(remote.events_file(self.nonce)))
        path.write_text("".join(json.dumps(e) + "\n" for e in self.events))
        self.active = False


@pytest.fixture
def conn(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[psycopg.Connection[Any]]:
    assert CONTAINER is not None and DSN is not None
    monkeypatch.setattr(remote, "EVENTS", tmp_path)
    # Each test starts from an empty queue. Neither role may delete requests,
    # so the owner clears them inside the container.
    subprocess.run(
        (
            *("docker", "exec", CONTAINER, "psql", "-U", "postgres", "-d", "findings"),
            *(
                "-qc",
                "DELETE FROM run_event; DELETE FROM run_request; DELETE FROM lab_job",
            ),
        ),
        check=True,
    )
    with psycopg.connect(DSN, autocommit=True) as connection:
        yield connection


def ask(jobs: list[str], who: str = "guest@example.com") -> int:
    """Insert a request the way the app does: as lab_reader."""
    assert DSN is not None
    reader = DSN.replace("lab_writer:writer", "lab_reader:reader")
    with psycopg.connect(reader, autocommit=True) as app:
        row = app.execute(
            "INSERT INTO run_request (jobs, requested_by) VALUES (%s, %s) RETURNING id",
            (jobs, who),
        ).fetchone()
    assert row is not None
    return int(row[0])


def events_of(request_id: int) -> list[tuple[int, dict[str, Any]]]:
    """A request's copied events, read as the app reads them: as lab_reader."""
    assert DSN is not None
    reader = DSN.replace("lab_writer:writer", "lab_reader:reader")
    with psycopg.connect(reader) as app:
        rows = app.execute(
            "SELECT seq, event FROM run_event WHERE request_id = %s ORDER BY seq",
            (request_id,),
        ).fetchall()
    return [(int(seq), event) for seq, event in rows]


def request(conn: psycopg.Connection[Any], request_id: int) -> dict[str, Any]:
    row = conn.execute(
        "SELECT status, run_id, ok, error, nonce FROM run_request WHERE id = %s",
        (request_id,),
    ).fetchone()
    assert row is not None
    return dict(zip(("status", "run_id", "ok", "error", "nonce"), row, strict=True))


def test_an_outcome_reads_the_run_and_its_result(tmp_path: Path) -> None:
    events = tmp_path / "n.jsonl"
    events.write_text(
        '{"type": "run", "run": "20261206T2100Z-27d8ae2"}\n'
        '{"type": "run_finished", "ok": false}\n'
    )
    assert worker.outcome(events) == Outcome("20261206T2100Z-27d8ae2", False, None)


def test_a_run_that_said_nothing_failed(tmp_path: Path) -> None:
    result = worker.outcome(tmp_path / "missing.jsonl")
    assert result.status == "failed"
    assert result.error is not None and "journalctl" in result.error


def test_a_lab_failure_is_the_error(tmp_path: Path) -> None:
    events = tmp_path / "n.jsonl"
    # The last line was cut off mid-write.
    events.write_text('{"type": "failed", "error": "no such job"}\n{"type": "ru')
    assert worker.outcome(events) == Outcome(None, None, "no such job")


@needs_db
def test_a_request_runs_as_lab_run_and_records_its_run(
    conn: psycopg.Connection[Any],
) -> None:
    request_id = ask(["semgrep"])
    box = Box([{"type": "run", "run": "R1"}, {"type": "run_finished", "ok": True}])
    worker.handle_queue(conn, box, JOBS, box.sleep)

    stored = request(conn, request_id)
    assert stored == {
        "status": "finished",
        "run_id": "R1",
        "ok": True,
        "error": None,
        "nonce": box.nonce,
    }
    (start,) = [c for c in box.commands if "systemd-run" in c.argv]
    assert start.argv[0] == "sudo", "run on the box itself, not over ssh"
    assert start.argv[-1] == "semgrep"
    # Written during the run's only sleep, and copied after it ended.
    assert [e["type"] for _, e in events_of(request_id)] == ["run", "run_finished"]


@needs_db
def test_a_busy_box_leaves_the_request_queued(conn: psycopg.Connection[Any]) -> None:
    request_id = ask(["semgrep"])
    box = Box([], busy=True)
    worker.handle_queue(conn, box, JOBS, box.sleep)
    assert request(conn, request_id)["status"] == "queued"
    assert not [c for c in box.commands if "systemd-run" in c.argv]


@needs_db
def test_an_unknown_job_fails_the_request_and_starts_nothing(
    conn: psycopg.Connection[Any],
) -> None:
    request_id = ask(["semgrep", "nmap"])
    box = Box([])
    worker.handle_queue(conn, box, JOBS, box.sleep)
    stored = request(conn, request_id)
    assert stored["status"] == "failed"
    assert "nmap" in stored["error"]
    assert not [c for c in box.commands if "systemd-run" in c.argv]


@needs_db
def test_a_restarted_worker_records_the_run_it_had_started(
    conn: psycopg.Connection[Any],
) -> None:
    request_id = ask(["semgrep"])
    claimed = worker.claim(conn)
    assert claimed is not None and claimed.id == request_id
    # The worker restarts here. The run went on, and has since ended.
    box = Box([{"type": "run", "run": "R2"}, {"type": "run_finished", "ok": True}])
    box.nonce = claimed.nonce
    box.sleep(0)

    (resumed,) = worker.in_progress(conn)
    assert resumed == Request(request_id, ("semgrep",), "guest@example.com", box.nonce)
    worker.wait(conn, box, resumed, box.sleep)
    assert request(conn, request_id)["run_id"] == "R2"
    assert [e["type"] for _, e in events_of(request_id)] == ["run", "run_finished"]


@needs_db
def test_events_are_copied_as_the_run_writes_them(
    conn: psycopg.Connection[Any], tmp_path: Path
) -> None:
    request_id = ask(["semgrep"])
    claimed = worker.claim(conn)
    assert claimed is not None
    events = tmp_path / "events.jsonl"

    # Mid-run: two whole lines, and a third still being written.
    events.write_text('{"type": "run"}\n{"type": "job_started"}\n{"type": "job_fin')
    sent = worker.forward(conn, claimed, events, 0)
    assert sent == 2
    assert [seq for seq, _ in events_of(request_id)] == [0, 1]

    # The third line finished, and a line cut short by a crash after it.
    events.write_text(
        '{"type": "run"}\n{"type": "job_started"}\n{"type": "job_finished"}\n'
        '{"type": "run_fini\n{"type": "failed"}\n'
    )
    sent = worker.forward(conn, claimed, events, sent)
    assert sent == 5
    # A restarted worker sends everything again; nothing is copied twice.
    worker.forward(conn, claimed, events, 0)
    copied = events_of(request_id)
    assert [seq for seq, _ in copied] == [0, 1, 2, 4]
    assert copied[2][1] == {"type": "job_finished"}


@needs_db
def test_publishing_replaces_the_job_list(conn: psycopg.Connection[Any]) -> None:
    worker.publish(conn, {"old": job("old")})
    labelled = replace(JOBS["semgrep"], title="Source", tool="Semgrep")
    worker.publish(conn, {**JOBS, "semgrep": labelled})
    # The writer may replace the list but not read it; the app reads it.
    assert DSN is not None
    reader = DSN.replace("lab_writer:writer", "lab_reader:reader")
    with psycopg.connect(reader) as app:
        rows = app.execute(
            "SELECT name, stores, title, tool, section FROM lab_job ORDER BY name"
        ).fetchall()
    # A job without a title shows its name; one without a tool has none.
    assert rows == [
        ("semgrep", "code", "Source", "Semgrep", "app"),
        ("zap-baseline", None, "zap-baseline", None, "app"),
    ]
