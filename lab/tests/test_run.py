"""A run, through DryRunRunner: what it reads, and what it would change."""

from __future__ import annotations

import io
import json
import os
import signal
import time
from dataclasses import replace
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path

import psycopg
import pytest
from fake import FakeRunner

from lab.command import Command, DryRunRunner, Effect, Result
from lab.job import Findings, Input, load_job
from lab.run import Status, Stopped, execute, run_id, stop_on_sigterm
from lab.store import Store, Upload
from lab.target import load_target
from lab.tools import semgrep_rules

SHA = "94dd831e710fe11d7f344d0cddee3003c8819f2f"
NOW = datetime(2026, 10, 17, 16, 30, tzinfo=UTC)
# Without its parser, so these tests about running a job need no store; the
# upload has its own tests below.
ZAP = replace(
    load_job(Path(str(files("lab") / "jobs" / "zap-baseline.toml"))), findings=None
)
TARGET = load_target(Path(str(files("lab") / "targets" / "pentest.toml")))


def lab_box(box: FakeRunner | None = None) -> FakeRunner:
    box = box or FakeRunner()
    box.on("getent", stdout="10.0.3.17       STREAM precogly.benchshed.com\n")
    box.on("aws", "ssm", stdout=SHA + "\n")
    # No built images yet.
    box.on("docker", "image", "inspect", returncode=1)
    return box


def test_run_id_sorts_by_time_and_names_the_commit() -> None:
    assert run_id(NOW, SHA) == "20261017T163000Z-94dd831"


def test_dry_run_reads_for_real_and_changes_nothing(tmp_path: Path) -> None:
    box, out = lab_box(), io.StringIO()
    rid, _ = execute([ZAP], TARGET, DryRunRunner(box, out), now=NOW, root=tmp_path)

    assert rid == "20261017T163000Z-94dd831"
    # Everything that reached the box was a read.
    assert all(c.effect is Effect.READ for c in box.commands)
    printed = out.getvalue().splitlines()
    assert printed[0].startswith(f"would run: mkdir -p {tmp_path}/runs/{rid}")
    assert "tee" in printed[1]
    docker_run = next(line for line in printed if "docker run" in line)
    assert "docker run" in docker_run
    assert "precogly.benchshed.com:10.0.3.17" in docker_run
    assert f"{tmp_path}/runs/{rid}/zap-baseline:/zap/wrk" in docker_run
    assert "https://precogly.benchshed.com" in docker_run


def test_a_job_with_inputs_builds_them_once_for_the_commit(tmp_path: Path) -> None:
    box, out = lab_box(), io.StringIO()
    trivy = replace(
        ZAP, name="trivy-images", inputs=frozenset({Input.IMAGES}), out_mount="/out"
    )
    execute(
        [trivy, replace(trivy, name="trivy-again")],
        TARGET,
        DryRunRunner(box, out),
        now=NOW,
        root=tmp_path,
    )

    printed = out.getvalue()
    # One checkout at exactly the commit, and each image built once although
    # two jobs want them.
    assert printed.count(f"fetch --quiet --depth 1 origin {SHA}") == 1
    assert printed.count(f"--tag lab/precogly-backend:{SHA}") == 1
    assert printed.count(f"--tag lab/precogly-frontend:{SHA}") == 1
    assert printed.count("docker save") == 2


def real_box(box: FakeRunner | None = None) -> FakeRunner:
    box = lab_box(box)
    # ZAP exits 2 for warnings; that is not a failure.
    box.on("docker", "run", returncode=2)
    return box


def meta(box: FakeRunner) -> dict[str, object]:
    tee = [c for c in box.commands if c.argv[:1] == ("tee",)][-1]
    assert tee.argv[1].endswith("meta.json")
    assert tee.stdin is not None
    doc = json.loads(tee.stdin)
    assert isinstance(doc, dict)
    return doc


def test_a_finished_job_records_where_its_report_is(tmp_path: Path) -> None:
    box = real_box()
    rid, [outcome] = execute([ZAP], TARGET, box, now=NOW, root=tmp_path)

    assert (outcome.status, outcome.exit_code) == (Status.OK, 2)
    report = f"{tmp_path}/runs/{rid}/zap-baseline/{ZAP.report}"
    assert outcome.report == report
    assert meta(box)["status"] == "ok"
    assert meta(box)["report"] == report


def test_a_missing_report_fails_the_job(tmp_path: Path) -> None:
    # A findings record resolves every finding a report lacks, so a job that
    # left nothing must not pass as a clean scan.
    box = real_box()
    box.on("test", "-s", returncode=1)
    _, [outcome] = execute([ZAP], TARGET, box, now=NOW, root=tmp_path)

    assert outcome.status is Status.FAILED
    assert outcome.report is None
    assert meta(box)["status"] == "failed"


def test_a_timeout_kills_the_container_and_is_not_reimported(tmp_path: Path) -> None:
    box = real_box()
    box.times_out("docker", "run")
    _, [outcome] = execute([ZAP], TARGET, box, now=NOW, root=tmp_path)

    assert outcome.status is Status.TIMEOUT
    assert (
        "docker",
        "kill",
        "lab-20261017t163000z-94dd831-zap-baseline",
    ) in box.argvs()
    assert outcome.report is None


def test_one_failed_job_does_not_stop_the_next(tmp_path: Path) -> None:
    box = real_box()
    box.times_out(
        "docker", "run", "--rm", "--name", "lab-20261017t163000z-94dd831-first"
    )
    first, second = replace(ZAP, name="first"), replace(ZAP, name="second")
    _, outcomes = execute([first, second], TARGET, box, now=NOW, root=tmp_path)
    assert [o.status for o in outcomes] == [Status.TIMEOUT, Status.OK]


def test_a_run_reports_each_job_as_it_starts_and_ends(tmp_path: Path) -> None:
    # The events a follower draws; the version event is the writer's, not the
    # run's, so it is not here.
    box = real_box()
    events: list[dict[str, object]] = []
    first, second = replace(ZAP, name="first"), replace(ZAP, name="second")
    execute(
        [first, second], TARGET, box, now=NOW, root=tmp_path, on_event=events.append
    )

    kinds = [(e["type"], e.get("job")) for e in events]
    assert kinds == [
        ("run", None),
        ("job_started", "first"),
        ("job_finished", "first"),
        ("job_started", "second"),
        ("job_finished", "second"),
        ("run_finished", None),
    ]
    assert events[0]["jobs"] == ["first", "second"]
    assert str(events[2]["report"]).endswith(f"/first/{ZAP.report}")
    assert events[-1]["ok"] is True


def test_a_stack_is_ready_before_the_job_and_always_removed(tmp_path: Path) -> None:
    box = real_box()
    stack = replace(ZAP, name="schemathesis", inputs=frozenset({Input.STACK}))
    execute([stack], TARGET, box, now=NOW, root=tmp_path)

    commands = box.argvs()
    up = next(
        i for i, argv in enumerate(commands) if argv[-2:] == ("--detach", "--wait")
    )
    scan = next(i for i, argv in enumerate(commands) if argv[:2] == ("docker", "run"))
    down = next(i for i, argv in enumerate(commands) if "down" in argv)
    assert up < scan < down
    assert "--volumes" in commands[down]
    assert "lab-20261017t163000z-94dd831-schemathesis_stack" in commands[scan]


class StopsDuring(FakeRunner):
    """A box where SIGTERM arrives while one job's container runs."""

    def __init__(self, job: str) -> None:
        super().__init__()
        self._name = f"lab-20261017t163000z-94dd831-{job}"

    def run(self, command: Command) -> Result:
        if command.argv[:5] == ("docker", "run", "--rm", "--name", self._name):
            self.commands.append(command)
            raise Stopped
        return super().run(command)


def test_a_stop_kills_the_job_records_it_and_runs_nothing_after(
    tmp_path: Path,
) -> None:
    box = real_box(StopsDuring("first"))
    events: list[dict[str, object]] = []
    first = replace(ZAP, name="first", findings=Findings.TRIVY)
    second = replace(ZAP, name="second")

    with pytest.raises(Stopped):
        execute(
            [first, second], TARGET, box, now=NOW, root=tmp_path, on_event=events.append
        )

    assert ("docker", "kill", "lab-20261017t163000z-94dd831-first") in box.argvs()
    # A partial report would resolve every finding it lacks.
    assert not any("psql" in argv for argv in box.argvs())
    assert meta(box)["status"] == "stopped"
    assert not any("second" in arg for a in box.argvs() for arg in a)
    assert [(e["type"], e.get("status"), e.get("stopped")) for e in events[-2:]] == [
        ("job_finished", "stopped", None),
        ("run_finished", None, True),
    ]


def test_the_first_sigterm_stops_and_the_next_is_ignored() -> None:
    previous = signal.getsignal(signal.SIGTERM)
    try:
        stop_on_sigterm()
        with pytest.raises(Stopped):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(1)
        # Cleanup must not be interrupted by systemd's or anyone's second signal.
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(0.1)
    finally:
        signal.signal(signal.SIGTERM, previous)


FIXTURE = Path(__file__).parent / "fixtures" / "trivy-backend.json"
SEMGREP_FIXTURE = Path(__file__).parent / "fixtures" / "semgrep.sarif"
ZAP_FIXTURE = Path(__file__).parent / "fixtures" / "zap-baseline.json"


class RecordingStore(Store):
    """Keeps each upload, so a test reads the rows a run would store."""

    def __init__(self) -> None:
        self.uploads: list[Upload] = []

    def save(self, upload: Upload) -> None:
        self.uploads.append(upload)


class RefusingStore(Store):
    def save(self, upload: Upload) -> None:
        raise psycopg.OperationalError("connection refused")


def report_box(report: Path) -> FakeRunner:
    box = lab_box()
    box.on("cat", stdout=report.read_text())
    return box


def test_a_stored_report_counts_its_findings(tmp_path: Path) -> None:
    job = replace(ZAP, findings=Findings.TRIVY)
    found = RecordingStore()
    _, (outcome,) = execute(
        [job], TARGET, report_box(FIXTURE), now=NOW, root=tmp_path, findings_store=found
    )

    assert outcome.status is Status.OK
    assert outcome.stored == 9
    (upload,) = found.uploads
    assert upload.table == "finding"
    assert upload.scan.job == job.name
    # One finding row per package the CVE affects.
    vulnerability = upload.columns.index("vulnerability")
    assert [r[vulnerability] for r in upload.rows].count("CVE-2025-69720") == 4


def test_a_semgrep_report_is_stored_as_code_findings(tmp_path: Path) -> None:
    job = replace(ZAP, findings=Findings.SEMGREP)
    found = RecordingStore()
    _, (outcome,) = execute(
        [job],
        TARGET,
        report_box(SEMGREP_FIXTURE),
        now=NOW,
        root=tmp_path,
        findings_store=found,
    )

    assert outcome.status is Status.OK
    assert outcome.stored == 4
    (upload,) = found.uploads
    assert upload.table == "code_finding"


def test_a_zap_report_is_stored_as_app_findings(tmp_path: Path) -> None:
    job = replace(ZAP, findings=Findings.ZAP)
    found = RecordingStore()
    _, (outcome,) = execute(
        [job],
        TARGET,
        report_box(ZAP_FIXTURE),
        now=NOW,
        root=tmp_path,
        findings_store=found,
    )

    assert outcome.status is Status.OK
    assert outcome.stored == 15
    (upload,) = found.uploads
    assert upload.table == "app_finding"


def test_a_run_of_the_pinned_rules_links_each_rules_file(tmp_path: Path) -> None:
    rules = tmp_path / "semgrep-rules" / semgrep_rules.pinned().commit / "rules"
    rules.mkdir(parents=True)
    job = replace(ZAP, findings=Findings.SEMGREP, inputs=frozenset({Input.RULES}))
    found = RecordingStore()
    execute(
        [job],
        TARGET,
        report_box(SEMGREP_FIXTURE),
        now=NOW,
        root=tmp_path,
        findings_store=found,
    )

    (upload,) = found.uploads
    refs = upload.columns.index("refs")
    links = [link for row in upload.rows for link in row[refs]]  # type: ignore[attr-defined]
    assert any(
        "semgrep-rules/blob/" in link
        and "dockerfile/security/missing-user.yaml" in link
        for link in links
    )


def test_a_failed_upload_is_not_ok(tmp_path: Path) -> None:
    # The report exists, but the store has none of it: showing `ok` here would
    # hide that the run's findings are missing from the store.
    job = replace(ZAP, findings=Findings.TRIVY)
    _, (outcome,) = execute(
        [job],
        TARGET,
        report_box(FIXTURE),
        now=NOW,
        root=tmp_path,
        findings_store=RefusingStore(),
    )

    assert outcome.status is Status.NOT_STORED
    assert outcome.stored is None
    assert outcome.report is not None
    assert outcome.error is not None and "not stored" in outcome.error
