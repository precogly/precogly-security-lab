"""Parsing Semgrep's SARIF into code findings.

The fixture is four results cut from Semgrep's real report on Precogly
27d8ae2: an open redirect matched twice on the same lines of one file, at
SARIF level warning; and a Dockerfile with no USER and a GitHub Actions shell
injection, both at level error.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lab.tools.sarif import SarifError, parse

FIXTURE = Path(__file__).parent / "fixtures" / "semgrep.sarif"


def test_paths_are_repository_paths_and_levels_are_severities() -> None:
    findings = parse(FIXTURE.read_text())
    got = {(f.rule.split(".")[-1], f.path, f.severity) for f in findings}
    assert ("open-redirect", "backend/apps/oauth/views.py", "medium") in got
    assert ("missing-user", "backend/Dockerfile", "high") in got
    assert ("run-shell-injection", ".github/workflows/ci.yml", "high") in got


def test_the_same_code_matched_twice_gets_two_keys() -> None:
    findings = parse(FIXTURE.read_text())
    redirects = [f for f in findings if f.rule.endswith("open-redirect")]
    assert len(redirects) == 2
    assert len({f.key for f in findings}) == len(findings)


def test_a_finding_moved_to_other_lines_keeps_its_key() -> None:
    report = json.loads(FIXTURE.read_text())
    for result in report["runs"][0]["results"]:
        region = result["locations"][0]["physicalLocation"]["region"]
        region["startLine"] += 10
        region["endLine"] += 10
    before = {f.key for f in parse(FIXTURE.read_text())}
    assert {f.key for f in parse(json.dumps(report))} == before


def test_tags_become_cwe_and_owasp_ids() -> None:
    (user,) = [f for f in parse(FIXTURE.read_text()) if f.rule.endswith("missing-user")]
    assert user.cwe == ("CWE-250",)
    assert user.owasp == ("A04:2021", "A06:2025")
    assert user.refs[0].startswith("https://semgrep.dev/r/")


def test_a_report_that_is_not_sarif_is_refused() -> None:
    with pytest.raises(SarifError, match=r"SARIF 2\.1\.0"):
        parse('{"SchemaVersion": 2}')
