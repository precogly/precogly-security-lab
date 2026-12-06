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

from lab.tools.trivy import ReportError, parse, parse_config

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


# The fixture's packages sit in two layers: Debian's, and the layer the Python
# image installs Python in. Treating only Debian's as the base stands in for an
# image whose own Dockerfile added the second.
DEBIAN_LAYER = "sha256:54ae9782e24f4abba5eebc5cc388f983b590abb011b69f20e0e592240bb7a698"


def test_a_finding_outside_the_base_layers_is_precoglys() -> None:
    findings = parse(FIXTURE.read_text(), frozenset({DEBIAN_LAYER}))
    origin = {f.package: f.origin for f in findings}
    assert origin["tar"] == "base"
    assert origin["libncursesw6"] == "dockerfile"
    assert origin["pip"] == "dependency"


def test_without_base_layers_there_is_no_origin() -> None:
    assert {f.origin for f in parse(FIXTURE.read_text())} == {None}


def test_a_finding_with_no_layer_is_refused_when_origins_are_wanted() -> None:
    report = json.loads(FIXTURE.read_text())
    del report["Results"][0]["Vulnerabilities"][0]["Layer"]
    with pytest.raises(ReportError, match="no layer"):
        parse(json.dumps(report), frozenset({DEBIAN_LAYER}))


CONFIG = Path(__file__).parent / "fixtures" / "trivy-config.json"


def test_config_failures_are_code_findings_about_whole_files() -> None:
    # Trivy's report on Precogly 27d8ae2: no USER and no HEALTHCHECK, in each
    # of the two Dockerfiles, none of them with a line.
    findings = parse_config(CONFIG.read_text())
    assert sorted((f.rule, f.path, f.severity) for f in findings) == [
        ("DS-0002", "backend/Dockerfile", "high"),
        ("DS-0002", "frontend/Dockerfile", "high"),
        ("DS-0026", "backend/Dockerfile", "low"),
        ("DS-0026", "frontend/Dockerfile", "low"),
    ]
    assert {f.start_line for f in findings} == {None}
    assert findings[0].refs[0].startswith("https://avd.aquasec.com/")
