"""PostgresStore against a real Postgres, writing as lab_writer.

Skipped unless FINDINGS_TEST_DB names a running container of the store's image
with terraform/findings-schema.sql applied, such as the one in the header of
app/src/server/store.test.ts, and FINDINGS_TEST_DSN is a libpq URL for
lab_writer on it, as test_worker.py describes. Rows are read back as postgres
through psql in that container.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import replace
from pathlib import Path

import psycopg
import pytest

from lab.store import PostgresStore, Scan, Upload, app_upload, package_upload
from lab.tools import zap
from lab.tools.trivy import parse

CONTAINER = os.environ.get("FINDINGS_TEST_DB")
DSN = os.environ.get("FINDINGS_TEST_DSN")
FIXTURE = Path(__file__).parent / "fixtures" / "trivy-backend.json"
ZAP_FIXTURE = Path(__file__).parent / "fixtures" / "zap-baseline.json"

pytestmark = pytest.mark.skipif(
    not (CONTAINER and DSN), reason="FINDINGS_TEST_DB and FINDINGS_TEST_DSN not set"
)


def save(upload: Upload) -> None:
    # As the writer role, so the test also checks its grants cover the columns.
    assert DSN is not None
    PostgresStore(lambda: psycopg.connect(DSN)).save(upload)


def psql(sql: str) -> str:
    assert CONTAINER is not None
    return subprocess.run(
        (
            *("docker", "exec", "-i", CONTAINER),
            *("psql", "-U", "postgres", "-d", "findings", "-v", "ON_ERROR_STOP=1"),
            *("--no-psqlrc", "-qtA", "--single-transaction"),
        ),
        input=sql,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def test_a_report_round_trips_through_the_store() -> None:
    run_id = "test-round-trip"
    findings = parse(FIXTURE.read_text())
    # Values that need escaping in COPY's text format or in an array.
    awkward = ("a,b", "{braces}", 'say "hi"', "back\\slash", "tab\there", "NULL", "")
    findings[0] = replace(findings[0], refs=awkward, title='comma, "quote"')
    scan = Scan(
        run_id,
        "trivy-backend",
        "891a2d7",
        "trivy",
        "2026-12-06T05:41:21Z",
        "2026-12-06T05:42:00Z",
    )

    psql(
        f"DELETE FROM finding WHERE run_id = '{run_id}';"
        f"DELETE FROM scan WHERE run_id = '{run_id}';"
    )
    save(package_upload(scan, findings))

    rows = psql(
        "SELECT vulnerability, package, status, fixed_version, cvss_score, "
        "cvss_source FROM finding "
        f"WHERE run_id = '{run_id}' ORDER BY vulnerability, package"
    ).splitlines()
    assert len(rows) == len(findings)
    # GHSA scores pip only in CVSS v4, so the v3 score is Red Hat's.
    pip = next(r for r in rows if r.split("|")[1] == "pip")
    assert pip.split("|")[2:] == ["fixed", "25.3", "5.3", "redhat"]

    first = findings[0]
    back = psql(
        f"SELECT title, refs FROM finding WHERE run_id = '{run_id}' "
        f"AND vulnerability = '{first.vulnerability}' AND purl = '{first.purl}'"
    )
    title, refs = back.rstrip("\n").split("|", 1)
    assert title == 'comma, "quote"'
    assert (
        refs
        == '{"a,b","{braces}","say \\"hi\\"","back\\\\slash","tab\there","NULL",""}'
    )


def test_a_zap_report_round_trips_through_the_store() -> None:
    run_id = "test-zap-round-trip"
    findings = zap.parse(ZAP_FIXTURE.read_text())
    scan = Scan(
        run_id,
        "zap-baseline",
        "27d8ae2",
        "zap",
        "2026-12-06T22:06:06Z",
        "2026-12-06T22:08:18Z",
    )

    psql(
        f"DELETE FROM app_finding WHERE run_id = '{run_id}';"
        f"DELETE FROM scan WHERE run_id = '{run_id}';"
    )
    save(app_upload(scan, findings))

    rows = psql(
        "SELECT key, severity, cardinality(urls) FROM app_finding "
        f"WHERE run_id = '{run_id}' ORDER BY key"
    ).splitlines()
    assert len(rows) == len(findings) == 15
    # The informational level, new with this table, is accepted.
    assert "10109|info|3" in rows
    assert "10055-4|medium|3" in rows


def test_a_rejected_row_stores_nothing_of_the_report() -> None:
    run_id = "test-rejected-row"
    findings = zap.parse(ZAP_FIXTURE.read_text())
    # A severity the table's CHECK refuses, on the last row.
    findings[-1] = replace(findings[-1], severity="severe")
    scan = Scan(
        run_id,
        "zap-baseline",
        "27d8ae2",
        "zap",
        "2026-12-06T22:06:06Z",
        "2026-12-06T22:08:18Z",
    )
    psql(
        f"DELETE FROM app_finding WHERE run_id = '{run_id}';"
        f"DELETE FROM scan WHERE run_id = '{run_id}';"
    )

    with pytest.raises(psycopg.errors.CheckViolation):
        save(app_upload(scan, findings))

    # The scan row went in before the findings did, and is gone with them.
    assert psql(f"SELECT count(*) FROM scan WHERE run_id = '{run_id}'") == "0\n"
