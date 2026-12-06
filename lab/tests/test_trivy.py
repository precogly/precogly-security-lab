"""Parsing Trivy's JSON report into findings.

The fixture is five vulnerabilities cut from the backend image's real report
at Precogly 891a2d7: one rated by Debian, one only by NVD that affects four
packages, one rated by nobody, one in a PyPI package, and one rated by Debian
that affects two packages.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lab.trivy import ReportError, parse

FIXTURE = Path(__file__).parent / "fixtures" / "trivy-backend.json"


def test_one_finding_per_vulnerability_and_package() -> None:
    findings = parse(FIXTURE.read_text())
    got = {
        (f.vulnerability, f.package): (f.severity, f.severity_source) for f in findings
    }
    assert got == {
        ("CVE-2005-2541", "tar"): ("low", "debian"),
        ("CVE-2025-69720", "libncursesw6"): ("high", "nvd"),
        ("CVE-2025-69720", "libtinfo6"): ("high", "nvd"),
        ("CVE-2025-69720", "ncurses-base"): ("high", "nvd"),
        ("CVE-2025-69720", "ncurses-bin"): ("high", "nvd"),
        ("CVE-2026-40558", "perl-base"): ("unknown", None),
        ("CVE-2025-8869", "pip"): ("medium", "ghsa"),
        ("CVE-2007-5686", "login.defs"): ("low", "debian"),
        ("CVE-2007-5686", "passwd"): ("low", "debian"),
    }


def test_rejects_a_report_that_is_not_trivy_json() -> None:
    with pytest.raises(ReportError, match="not a Trivy JSON report"):
        parse('{"bomFormat": "CycloneDX"}')


def test_rejects_a_finding_with_no_purl() -> None:
    # The store matches a finding across runs by (vulnerability, purl).
    report = json.loads(FIXTURE.read_text())
    del report["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["PURL"]
    with pytest.raises(ReportError, match="has no purl"):
        parse(json.dumps(report))
