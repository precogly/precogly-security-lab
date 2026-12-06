"""Tests the upload script against a real Postgres, running as lab_writer.

Skipped unless FINDINGS_TEST_DB names a running container of the store's image
with terraform/findings-schema.sql applied, such as the one in the header of
app/src/server/store.test.ts. The script is piped into psql in that container,
as the scanner box pipes it into its own.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from lab import zap
from lab.store import Scan, app_script, script
from lab.trivy import parse

CONTAINER = os.environ.get("FINDINGS_TEST_DB")
FIXTURE = Path(__file__).parent / "fixtures" / "trivy-backend.json"
ZAP_FIXTURE = Path(__file__).parent / "fixtures" / "zap-baseline.json"

pytestmark = pytest.mark.skipif(not CONTAINER, reason="FINDINGS_TEST_DB is not set")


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
    # Values chosen to break a hand-built array literal or CSV field.
    awkward = ("a,b", "{braces}", 'say "hi"', "back\\slash", "NULL", "")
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
    # As the writer role, so the test also checks its grants cover the columns.
    psql("SET ROLE lab_writer;\n" + script(scan, findings))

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
    assert refs == '{"a,b","{braces}","say \\"hi\\"","back\\\\slash","NULL",""}'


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
    psql("SET ROLE lab_writer;\n" + app_script(scan, findings))

    rows = psql(
        "SELECT key, severity, cardinality(urls) FROM app_finding "
        f"WHERE run_id = '{run_id}' ORDER BY key"
    ).splitlines()
    assert len(rows) == len(findings) == 15
    # The informational level, new with this table, is accepted.
    assert "10109|info|3" in rows
    assert "10055-4|medium|3" in rows
