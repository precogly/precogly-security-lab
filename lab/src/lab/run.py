"""One run: jobs against a target, at the commit the instance deploys."""

from __future__ import annotations

import hashlib
import json
import signal
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from importlib.resources import files
from pathlib import Path

import psycopg

import lab
from lab import inputs, store
from lab.command import (
    CommandError,
    CommandRunner,
    CommandTimeout,
    aws,
    dns,
    docker,
    fs,
)
from lab.container import Run, built_image_ref, container_name, run_args
from lab.events import Event, event
from lab.job import Findings, Input, Job
from lab.target import Target
from lab.tools import sarif, semgrep_rules, trivy, zap

# Terraform's default region.
REGION = "us-east-1"
# Run directories, inputs, reports and logs, on the scanner box.
ROOT = Path("/var/lib/lab")
# What a dry run reads in place of each parser's report.
_EMPTY_TRIVY = '{"SchemaVersion": 2, "Results": []}'
_EMPTY_REPORTS = {
    Findings.TRIVY: _EMPTY_TRIVY,
    Findings.TRIVY_CONFIG: _EMPTY_TRIVY,
    Findings.SEMGREP: '{"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]}',
    Findings.ZAP: '{"site": []}',
}


class Status(StrEnum):
    OK = "ok"
    # The job ended without a non-empty report.
    FAILED = "failed"
    TIMEOUT = "timeout"
    # The run was stopped (`lab run --remote --stop`) while this job ran. Its
    # report is partial.
    STOPPED = "stopped"
    # The report is on the scanner box, but the report did not parse or the
    # upload failed. The upload is one transaction, so no row from it is in
    # the findings store.
    NOT_STORED = "not_stored"


class Stopped(Exception):
    """lab was asked to stop, by SIGTERM from `systemctl stop lab-run`."""


def stop_on_sigterm() -> None:
    """Turn the first SIGTERM into `Stopped`, so cleanup runs; ignore the rest.

    Python's default for SIGTERM exits at once and skips every `finally`. Raised
    while lab waits on `docker run`, `Stopped` also makes subprocess kill that
    client; the container is the daemon's, so `execute` kills it by name.
    """

    def handler(signum: int, frame: object) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise Stopped

    signal.signal(signal.SIGTERM, handler)


@dataclass(frozen=True)
class Outcome:
    """What one job did in one run; written to its meta.json."""

    job: str
    image: str
    version: str
    precogly_sha: str
    run_id: str
    started: str
    finished: str
    status: Status
    # The container's exit code, recorded only: scanners exit non-zero when
    # they find something, so success is judged by the report.
    exit_code: int | None
    # Where the job's report is, on the machine that ran it; None unless OK or
    # NOT_STORED.
    report: str | None
    # Findings the store took from the report; None for a job with no parser.
    stored: int | None
    error: str | None


def run_id(now: datetime, sha: str) -> str:
    """Sorts by time, and names the commit: 20261017T163000Z-94dd831."""
    return f"{now.astimezone(UTC):%Y%m%dT%H%M%SZ}-{sha[:7]}"


def assets_dir(job: Job) -> Path | None:
    """A job's assets ship inside the lab package, at lab/<assets>."""
    return Path(str(files("lab") / job.assets)) if job.assets else None


def tool_version(job: Job) -> str:
    """The scanner's version for meta.json: the image tag, or lab's own."""
    if job.built_image:
        return f"lab {lab.__version__}"
    name = job.image.rsplit("/", 1)[-1]
    return name.split("@", 1)[1] if "@" in name else name.partition(":")[2]


def stack_project(run_id: str, job: str) -> str:
    """Compose project name, and therefore network prefix, for one job."""
    return f"lab-{run_id}-{job}".lower()


def _stack_environment(run_id: str, job: Job, sha: str) -> dict[str, str]:
    # These credentials protect only an internal, throwaway network. Deriving
    # them avoids persisting state while keeping dry runs reproducible.
    def credential(label: str) -> str:
        return hashlib.sha256(f"{run_id}:{job.name}:{label}".encode()).hexdigest()

    return {
        "BACKEND_IMAGE": built_image_ref("precogly-backend", sha),
        "POSTGRES_PASSWORD": credential("postgres"),
        "SECRET_KEY": credential("django"),
    }


def execute(
    jobs: list[Job],
    target: Target,
    runner: CommandRunner,
    *,
    now: datetime,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    root: Path = ROOT,
    region: str = REGION,
    on_event: Callable[[Event], None] = lambda _: None,
    findings_store: store.Store | None = None,
) -> tuple[str, list[Outcome]]:
    """Run each job and check it left a non-empty report. Returns the run ID
    and one outcome per job.

    A job with a parser stores its findings in `findings_store`, which a run of
    such a job must be given. Through DryRunRunner and DryRunStore this prints
    every change it would make, having read the real target address and SHA.
    `on_event` is told of the run and of each job as it starts and ends; see
    `lab.events`.
    """
    address = dns.private_address(runner, target.host)
    sha = aws.precogly_sha(runner, region)
    rid = run_id(now, sha)
    on_event(event("run", clock(), run=rid, precogly=sha, jobs=[j.name for j in jobs]))

    run_dir = root / "runs" / rid
    runner.run(fs.mkdir(run_dir))
    target_json = run_dir / "target.json"
    runner.run(fs.write_text(target_json, target.as_json()))

    wanted = frozenset().union(*(job.inputs for job in jobs))
    inputs.prune(runner, sha, root)
    prepared = inputs.prepare(runner, wanted, sha, root)

    outcomes = []
    for job in jobs:
        out_dir = run_dir / job.name
        runner.run(fs.mkdir(out_dir))
        owns_stack = Input.STACK in job.inputs
        project = stack_project(rid, job.name)
        run = Run(
            run_id=rid,
            precogly_sha=sha,
            target_url="http://backend:8000" if owns_stack else target.url,
            target_host="backend" if owns_stack else target.host,
            target_ip=address,
            out_dir=out_dir,
            target_json=target_json,
            inputs=prepared,
            assets_dir=assets_dir(job),
            network=f"{project}_stack" if owns_stack else "bridge",
        )
        started = clock()
        on_event(event("job_started", started, job=job.name))
        # Read even on a dry run: it proves each secret exists and is readable,
        # and the value stays in memory, redacted wherever it would be shown.
        secrets = {
            env: aws.job_secret(runner, name, region)
            for name, env in job.secret_env.items()
        }
        exit_code: int | None = None
        report_path: str | None = None
        error: str | None = None
        stopping = False
        stack_file = Path(str(files("lab") / "stacks" / "precogly" / "compose.yml"))
        stack_env = _stack_environment(rid, job, sha)
        try:
            if owns_stack:
                runner.run(
                    docker.compose_up(
                        stack_file,
                        project,
                        environment=stack_env,
                    )
                )
            try:
                exit_code = runner.run(
                    docker.run_job(
                        run_args(job, run),
                        secrets=secrets,
                        timeout=job.timeout_seconds,
                        log=out_dir / "job.log",
                    )
                ).returncode
            except CommandTimeout as err:
                # The timeout killed the docker client, not the container.
                runner.run(docker.kill(container_name(job, run)))
                status, error = Status.TIMEOUT, str(err)
            else:
                status = Status.OK
        except Stopped:
            # As for a timeout: the client is gone and the container is not.
            runner.run(docker.kill(container_name(job, run)))
            status, error = Status.STOPPED, "stopped by `lab run --remote --stop`"
            stopping = True
        finally:
            if owns_stack:
                runner.run(
                    docker.compose_logs(
                        stack_file,
                        project,
                        out_dir / "backend.log",
                        environment=stack_env,
                    )
                )
                runner.run(
                    docker.compose_down(stack_file, project, environment=stack_env)
                )

        if status is Status.OK:
            report = out_dir / job.report
            # A findings record resolves every finding a report lacks, so a
            # missing or empty report must never count as a clean scan.
            if not fs.non_empty(runner, report):
                status = Status.FAILED
                error = f"no report at {report}; see {out_dir / 'job.log'}"
            else:
                report_path = str(report)

        stored: int | None = None
        if status is Status.OK and job.findings is not None:
            scan = store.Scan(
                run_id=rid,
                job=job.name,
                precogly_sha=sha,
                tool=job.image,
                started=started.isoformat(),
                finished=clock().isoformat(),
            )
            try:
                # A dry run reads a report with no findings: the job that
                # would have written one was not run.
                text = fs.read_text(
                    runner, out_dir / job.report, assume=_EMPTY_REPORTS[job.findings]
                )
                upload = _upload(runner, job, text, prepared, scan)
                if findings_store is None:
                    raise AssertionError(
                        f"{job.name} stores findings; pass findings_store"
                    )
                findings_store.save(upload)
            except (
                CommandError,
                psycopg.Error,
                trivy.ReportError,
                sarif.SarifError,
                zap.ReportError,
            ) as err:
                status = Status.NOT_STORED
                error = f"report kept at {report_path}; not stored: {err}"
            else:
                stored = len(upload.rows)

        outcome = Outcome(
            job=job.name,
            image=job.image,
            version=tool_version(job),
            precogly_sha=sha,
            run_id=rid,
            started=started.isoformat(),
            finished=clock().isoformat(),
            status=status,
            exit_code=exit_code,
            report=report_path,
            stored=stored,
            error=error,
        )
        meta = json.dumps(asdict(outcome), indent=2) + "\n"
        runner.run(fs.write_text(out_dir / "meta.json", meta))
        outcomes.append(outcome)
        on_event(
            event(
                "job_finished",
                clock(),
                job=job.name,
                status=str(status),
                report=report_path,
                stored=stored,
                error=error,
            )
        )
        if stopping:
            # The jobs after this one are not run.
            on_event(event("run_finished", clock(), run=rid, ok=False, stopped=True))
            raise Stopped
    ok = all(o.status is Status.OK for o in outcomes)
    on_event(event("run_finished", clock(), run=rid, ok=ok))
    return rid, outcomes


def _upload(
    runner: CommandRunner,
    job: Job,
    report: str,
    prepared: dict[Input, Path],
    scan: store.Scan,
) -> store.Upload:
    """`report` as rows for the store, read with the job's parser."""
    match job.findings:
        case Findings.TRIVY:
            base_layers = None
            if job.scans_image is not None:
                path = inputs.base_layers_path(prepared[Input.IMAGES], job.scans_image)
                listed = fs.read_text(runner, path, assume="[]")
                base_layers = frozenset(json.loads(listed))
            findings = trivy.parse(report, base_layers)
            return store.package_upload(scan, findings)
        case Findings.TRIVY_CONFIG:
            code = trivy.parse_config(report)
            return store.code_upload(scan, code)
        case Findings.SEMGREP:
            code = sarif.parse(report)
            # A run of the pinned rules carries no link to a rule; the
            # registry's own runs link its semgrep.dev page.
            if Input.RULES in job.inputs:
                rules = semgrep_rules.pinned()
                code = [
                    replace(f, refs=(url, *f.refs))
                    if (url := rules.source_url(f.rule))
                    else f
                    for f in code
                ]
            return store.code_upload(scan, code)
        case Findings.ZAP:
            app = zap.parse(report)
            return store.app_upload(scan, app)
        case None:
            raise AssertionError("called only for a job with a parser")
