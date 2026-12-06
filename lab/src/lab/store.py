"""The findings store: Postgres on the findings box, written to with psql.

One job's report becomes one `scan` row and one of: a `finding` row per
(vulnerability, package), a `code_finding` row per rule matched in Precogly's
repository, or an `app_finding` row per alert raised against the running
Precogly. They go in a single transaction: the store holds a
report whole or not at all. The tables are created by the findings box's first boot
(terraform/findings-schema.sql); this module only inserts.

The rows travel as `COPY ... FROM STDIN` in CSV rather than as INSERT
statements, so nothing from a scanner's report is ever parsed as SQL. Every
non-null field is quoted, which also keeps a value of `\\.` from ending the
data early: PostgreSQL treats a quoted `\\.` as data.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from dataclasses import dataclass

from lab.app_finding import AppFinding
from lab.code import CodeFinding
from lab.command import Command, CommandRunner, Effect, aws
from lab.trivy import Finding

# The client runs from the server's image, so psql and the server share a
# version and the scanner box needs nothing installed. Keep this in step with
# the image in terraform/findings-user-data.sh.tftpl.
PSQL_IMAGE = "postgres:18.7"

SECRET = f"{aws.PROJECT}/findings-db"

_SCAN_COLUMNS = "run_id, job, precogly_sha, tool, started, finished"
_FINDING_COLUMNS = (
    "run_id, job, vulnerability, purl, package, version, severity, severity_source, "
    "status, fixed_version, title, description, cvss_score, cvss_vector, "
    "cvss_source, cwe, published, primary_url, refs, origin"
)
_CODE_COLUMNS = (
    "run_id, job, key, rule, path, start_line, end_line, severity, message, "
    "title, code, cwe, owasp, refs"
)
_APP_COLUMNS = (
    "run_id, job, key, rule, title, severity, confidence, description, solution, "
    "other_info, urls, param, evidence, cwe, refs"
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


def connection(runner: CommandRunner, region: str) -> Connection:
    doc = json.loads(aws.secret(runner, SECRET, region))
    return Connection(
        host=doc["host"],
        port=int(doc["port"]),
        dbname=doc["dbname"],
        username=doc["username"],
        password=doc["password"],
    )


def script(scan: Scan, findings: Sequence[Finding]) -> str:
    """The psql input that stores one scan and its package findings."""
    out = _scan(scan)
    out.write(f"COPY finding ({_FINDING_COLUMNS}) FROM STDIN WITH (FORMAT csv);\n")
    _rows(
        out,
        [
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
                str(f.cvss.score) if f.cvss else None,
                f.cvss.vector if f.cvss else None,
                f.cvss.source if f.cvss else None,
                _array(f.cwe),
                f.published,
                f.primary_url,
                _array(f.refs),
                f.origin,
            )
            for f in findings
        ],
    )
    return out.getvalue()


def code_script(scan: Scan, findings: Sequence[CodeFinding]) -> str:
    """The psql input that stores one scan and its code findings."""
    out = _scan(scan)
    out.write(f"COPY code_finding ({_CODE_COLUMNS}) FROM STDIN WITH (FORMAT csv);\n")
    _rows(
        out,
        [
            (
                scan.run_id,
                scan.job,
                f.key,
                f.rule,
                f.path,
                None if f.start_line is None else str(f.start_line),
                None if f.end_line is None else str(f.end_line),
                f.severity,
                f.message,
                f.title,
                f.code,
                _array(f.cwe),
                _array(f.owasp),
                _array(f.refs),
            )
            for f in findings
        ],
    )
    return out.getvalue()


def app_script(scan: Scan, findings: Sequence[AppFinding]) -> str:
    """The psql input that stores one scan and its app findings."""
    out = _scan(scan)
    out.write(f"COPY app_finding ({_APP_COLUMNS}) FROM STDIN WITH (FORMAT csv);\n")
    _rows(
        out,
        [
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
                _array(f.urls),
                f.param,
                f.evidence,
                _array(f.cwe),
                _array(f.refs),
            )
            for f in findings
        ],
    )
    return out.getvalue()


def _scan(scan: Scan) -> io.StringIO:
    out = io.StringIO()
    out.write(f"COPY scan ({_SCAN_COLUMNS}) FROM STDIN WITH (FORMAT csv);\n")
    row = (
        scan.run_id,
        scan.job,
        scan.precogly_sha,
        scan.tool,
        scan.started,
        scan.finished,
    )
    _rows(out, [row])
    return out


def _array(values: Sequence[str]) -> str:
    """A Postgres text[] literal. Each element is double-quoted with `\\` and
    `"` escaped, so commas, braces and the word NULL stay text."""
    quoted = (v.replace("\\", "\\\\").replace('"', '\\"') for v in values)
    return "{" + ",".join(f'"{v}"' for v in quoted) + "}"


def _rows(out: io.StringIO, rows: list[tuple[str | None, ...]]) -> None:
    # QUOTE_NOTNULL writes None unquoted and empty, which COPY's CSV format
    # reads as NULL; every other field is quoted.
    csv.writer(out, quoting=csv.QUOTE_NOTNULL, lineterminator="\n").writerows(rows)
    out.write("\\.\n")


def upload(conn: Connection, sql: str) -> Command:
    # sslmode=require encrypts without checking the certificate, which the
    # box generates for itself at first boot. The password reaches psql
    # through PGPASSWORD, passed by name to the container, so it is on no
    # command line.
    dsn = (
        f"host={conn.host} port={conn.port} dbname={conn.dbname} "
        f"user={conn.username} sslmode=require"
    )
    return Command(
        (
            *("docker", "run", "--rm", "-i", "--env", "PGPASSWORD", PSQL_IMAGE),
            *("psql", dsn, "--no-psqlrc", "--quiet", "--single-transaction"),
            *("--set", "ON_ERROR_STOP=1", "--file", "-"),
        ),
        Effect.WRITE,
        env={"PGPASSWORD": conn.password},
        secret=frozenset({"PGPASSWORD"}),
        stdin=sql,
        # Arbitrary: the first upload on a box pulls the image, 169 MB.
        timeout=300,
    )
