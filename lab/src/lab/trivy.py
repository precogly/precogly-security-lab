"""Trivy's JSON image report, as one finding per (vulnerability, package).

Trivy's own format rather than CycloneDX, which Trivy also writes, because
only this one keeps the severity Trivy chose for each finding (`Severity`, and
`SeveritySource` when one source decided it). CycloneDX lists every source's
rating, so a reader has to re-derive that choice from trivy-db's precedence
rules, which change with the database. The two formats hold the same pairs:
898 in the backend image's reports at Precogly 891a2d7 (2026-12-06).
"""

from __future__ import annotations

import json
from dataclasses import dataclass

# Trivy's severities, lowercased for storage.
SEVERITIES = frozenset({"critical", "high", "medium", "low", "unknown"})


class ReportError(ValueError):
    """A report that is not a Trivy JSON report this parser can read."""


@dataclass(frozen=True, order=True)
class Finding:
    vulnerability: str
    purl: str
    package: str
    version: str
    severity: str
    # The source whose rating Trivy took; None when no source rated the
    # vulnerability.
    severity_source: str | None


def parse(text: str) -> list[Finding]:
    """Every (vulnerability, package) pair in the report, sorted.

    Raises ReportError for anything but a Trivy JSON report of schema 2, for a
    finding with no purl (it could not be matched against the next run's), and
    for a severity outside SEVERITIES.
    """
    try:
        report = json.loads(text)
    except json.JSONDecodeError as err:
        raise ReportError(f"not JSON: {err}") from err
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ReportError("not a Trivy JSON report: SchemaVersion is not 2")

    findings = set()
    for result in report.get("Results", []):
        # Trivy writes null, not [], for a target with no vulnerabilities.
        for vuln in result.get("Vulnerabilities") or []:
            vid = vuln["VulnerabilityID"]
            purl = vuln.get("PkgIdentifier", {}).get("PURL")
            if not purl:
                raise ReportError(f"{vid} in {vuln['PkgName']} has no purl")
            severity = vuln["Severity"].lower()
            if severity not in SEVERITIES:
                raise ReportError(f"{vid} has severity {vuln['Severity']!r}")
            findings.add(
                Finding(
                    vulnerability=vid,
                    purl=purl,
                    package=vuln["PkgName"],
                    version=vuln["InstalledVersion"],
                    severity=severity,
                    severity_source=vuln.get("SeveritySource") or None,
                )
            )
    return sorted(findings)
