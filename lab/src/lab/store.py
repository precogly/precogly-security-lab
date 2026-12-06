"""The findings store: Postgres on the findings box, written to with psycopg.

One job's report becomes one `scan` row and one of: a `finding` row per
(vulnerability, package), a `code_finding` row per rule matched in Precogly's
repository, or an `app_finding` row per alert raised against the running
Precogly. They go in a single transaction: the store holds a report whole or
not at all. The tables are created by the findings box's first boot
(terraform/findings-schema.sql); this module only inserts.

The rows travel as `COPY ... FROM STDIN` rather than as INSERT statements, so
nothing from a scanner's report is ever parsed as SQL. psycopg writes each value
in COPY's format itself: `None` as NULL, a list as an array, and a backslash or
tab inside a value escaped.

A run writes through a Store (docs/design.md, "The findings store", item 5):
PostgresStore for a real run, DryRunStore for `--dry-run`, and a recording one
in the run tests.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, TextIO

import psycopg
from psycopg import sql

from lab.app_finding import AppFinding
from lab.code import CodeFinding
from lab.command import CommandRunner, aws
from lab.tools.trivy import Finding

SECRET = f"{aws.PROJECT}/findings-db"

_SCAN_COLUMNS = ("run_id", "job", "precogly_sha", "tool", "started", "finished")
_FINDING_COLUMNS = (
    *("run_id", "job", "vulnerability", "purl", "package", "version", "severity"),
    *("severity_source", "status", "fixed_version", "title", "description"),
    *("cvss_score", "cvss_vector", "cvss_source", "cwe", "published", "primary_url"),
    *("refs", "origin"),
)
_CODE_COLUMNS = (
    *("run_id", "job", "key", "rule", "path", "start_line", "end_line", "severity"),
    *("message", "title", "code", "cwe", "owasp", "refs"),
)
_APP_COLUMNS = (
    *("run_id", "job", "key", "rule", "title", "severity", "confidence"),
    *("description", "solution", "other_info", "urls", "param", "evidence", "cwe"),
    "refs",
)


@dataclass(frozen=True)
class Connection:
    """The secret Terraform writes for the store's writer role."""

    host: str
    port: int
    dbname: str
    username: str
    password: str


@dataclass(frozen=True)
class Scan:
    run_id: str
    job: str
    precogly_sha: str
    tool: str
    started: str
    finished: str


@dataclass(frozen=True)
class Upload:
    """One job's report as the store takes it: its scan, and its findings as
    rows of one table, each row's values in `columns` order."""

    scan: Scan
    table: str
    columns: tuple[str, ...]
    rows: list[tuple[object, ...]]


class Store(Protocol):
    def save(self, upload: Upload) -> None:
        """Store `upload` whole, or raise and store none of it."""
        ...


def connection(runner: CommandRunner, region: str) -> Connection:
    doc = json.loads(aws.secret(runner, SECRET, region))
    return Connection(
        host=doc["host"],
        port=int(doc["port"]),
        dbname=doc["dbname"],
        username=doc["username"],
        password=doc["password"],
    )


def connect(
    runner: CommandRunner, region: str, application_name: str, **options: Any
) -> psycopg.Connection[Any]:
    """Connect to the store as lab_writer, with the secret Terraform wrote.

    sslmode=require encrypts without checking the certificate, which the box
    generates for itself at first boot. `options` go to psycopg.connect.
    """
    secret = connection(runner, region)
    return psycopg.connect(
        host=secret.host,
        port=secret.port,
        dbname=secret.dbname,
        user=secret.username,
        password=secret.password,
        sslmode="require",
        connect_timeout=10,
        application_name=application_name,
        **options,
    )


class PostgresStore(Store):
    """Writes each upload in its own transaction, on a connection of its own:
    a run uploads once per job, minutes apart, so a held connection would only
    sit idle between jobs."""

    def __init__(self, connect: Callable[[], psycopg.Connection[Any]]) -> None:
        self._connect = connect

    def save(self, upload: Upload) -> None:
        # Leaving the block commits, or rolls back if anything raised.
        with self._connect() as conn, conn.cursor() as cur:
            _copy(cur, "scan", _SCAN_COLUMNS, [_scan_row(upload.scan)])
            _copy(cur, upload.table, upload.columns, upload.rows)


class DryRunStore(Store):
    """Prints what it would store, and connects to nothing."""

    def __init__(self, out: TextIO = sys.stdout) -> None:
        self._out = out

    def save(self, upload: Upload) -> None:
        print(
            f"would store: scan {upload.scan.run_id}/{upload.scan.job}, "
            f"and {len(upload.rows)} rows in {upload.table}",
            file=self._out,
        )


def _copy(
    cur: psycopg.Cursor[Any],
    table: str,
    columns: tuple[str, ...],
    rows: Sequence[tuple[object, ...]],
) -> None:
    statement = sql.SQL("COPY {} ({}) FROM STDIN").format(
        sql.Identifier(table), sql.SQL(", ").join(map(sql.Identifier, columns))
    )
    with cur.copy(statement) as copy:
        for row in rows:
            copy.write_row(row)


def _scan_row(scan: Scan) -> tuple[object, ...]:
    return (
        scan.run_id,
        scan.job,
        scan.precogly_sha,
        scan.tool,
        scan.started,
        scan.finished,
    )


def package_upload(scan: Scan, findings: Sequence[Finding]) -> Upload:
    """One scan and its package findings."""
    # Lists, not tuples: psycopg writes a list as an array.
    rows: list[tuple[object, ...]] = [
        (
            scan.run_id,
            scan.job,
            f.vulnerability,
            f.purl,
            f.package,
            f.version,
            f.severity,
            f.severity_source,
            f.status,
            f.fixed_version,
            f.title,
            f.description,
            f.cvss.score if f.cvss else None,
            f.cvss.vector if f.cvss else None,
            f.cvss.source if f.cvss else None,
            list(f.cwe),
            f.published,
            f.primary_url,
            list(f.refs),
            f.origin,
        )
        for f in findings
    ]
    return Upload(scan, "finding", _FINDING_COLUMNS, rows)


def code_upload(scan: Scan, findings: Sequence[CodeFinding]) -> Upload:
    """One scan and its code findings."""
    rows: list[tuple[object, ...]] = [
        (
            scan.run_id,
            scan.job,
            f.key,
            f.rule,
            f.path,
            f.start_line,
            f.end_line,
            f.severity,
            f.message,
            f.title,
            f.code,
            list(f.cwe),
            list(f.owasp),
            list(f.refs),
        )
        for f in findings
    ]
    return Upload(scan, "code_finding", _CODE_COLUMNS, rows)


def app_upload(scan: Scan, findings: Sequence[AppFinding]) -> Upload:
    """One scan and its app findings."""
    rows: list[tuple[object, ...]] = [
        (
            scan.run_id,
            scan.job,
            f.key,
            f.rule,
            f.title,
            f.severity,
            f.confidence,
            f.description,
            f.solution,
            f.other_info,
            list(f.urls),
            f.param,
            f.evidence,
            list(f.cwe),
            list(f.refs),
        )
        for f in findings
    ]
    return Upload(scan, "app_finding", _APP_COLUMNS, rows)
