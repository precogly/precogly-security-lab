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

from lab.code import CodeFinding, repo_path, with_keys

# Trivy's severities, lowercased for storage.
SEVERITIES = frozenset({"critical", "high", "medium", "low", "unknown"})

# trivy-db's statuses (pkg/types/status.go at d5a79a8). The store's CHECK
# constraint lists the same eight.
STATUSES = frozenset(
    {
        "unknown",
        "not_affected",
        "affected",
        "fixed",
        "under_investigation",
        "will_not_fix",
        "fix_deferred",
        "end_of_life",
    }
)

# Whose CVSS v3 to keep when several sources score a vulnerability. Trivy's
# severity source rarely has one: Debian rates without CVSS, so in the backend
# image's report at Precogly 891a2d7 (2026-12-06) it had a V3 score for 17 of
# 878 vulnerabilities. NVD scores the CVE itself; Red Hat scores its own build
# of the package, so it comes last of the named sources. Any other source
# follows, in name order.
CVSS_PRECEDENCE = ("nvd", "ghsa", "redhat")

# Where a vulnerable package came from (docs/design.md, "The findings store",
# item 9). The store's CHECK constraint lists the same three.
ORIGINS = frozenset({"base", "dockerfile", "dependency"})


class ReportError(ValueError):
    """A report that is not a Trivy JSON report this parser can read."""


@dataclass(frozen=True, order=True)
class Cvss:
    score: float
    vector: str
    source: str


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
    status: str
    fixed_version: str | None = None
    title: str | None = None
    description: str | None = None
    cvss: Cvss | None = None
    cwe: tuple[str, ...] = ()
    # As Trivy writes it, an RFC 3339 timestamp; Postgres parses it.
    published: str | None = None
    primary_url: str | None = None
    refs: tuple[str, ...] = ()
    # One of ORIGINS; None when parsed without the base image's layers.
    origin: str | None = None


def _cvss(scores: dict[str, dict[str, object]]) -> Cvss | None:
    order = [*CVSS_PRECEDENCE, *sorted(set(scores) - set(CVSS_PRECEDENCE))]
    for source in order:
        entry = scores.get(source, {})
        score, vector = entry.get("V3Score"), entry.get("V3Vector")
        if isinstance(score, (int, float)) and isinstance(vector, str):
            return Cvss(float(score), vector, source)
    return None


def parse(text: str, base_layers: frozenset[str] | None = None) -> list[Finding]:
    """Every (vulnerability, package) pair in the report, sorted.

    With `base_layers`, the diff IDs of the base image's layers, each finding
    gets an origin: `base` when its package's layer is one of them, otherwise
    `dockerfile` for an OS package and `dependency` for any other.

    Raises ReportError for anything but a Trivy JSON report of schema 2, for a
    finding with no purl (it could not be matched against the next run's), for
    a severity outside SEVERITIES or a status outside STATUSES, and for two
    different records of the same (vulnerability, purl), which the store's
    primary key could hold only one of. With `base_layers`, also raises for a
    finding Trivy gives no layer.
    """
    try:
        report = json.loads(text)
    except json.JSONDecodeError as err:
        raise ReportError(f"not JSON: {err}") from err
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ReportError("not a Trivy JSON report: SchemaVersion is not 2")

    findings: dict[tuple[str, str], Finding] = {}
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
            status = vuln.get("Status", "unknown")
            if status not in STATUSES:
                raise ReportError(f"{vid} has status {status!r}")
            origin = None
            if base_layers is not None:
                layer = (vuln.get("Layer") or {}).get("DiffID")
                if not layer:
                    raise ReportError(f"{vid} in {purl} has no layer")
                if layer in base_layers:
                    origin = "base"
                elif result.get("Class") == "os-pkgs":
                    origin = "dockerfile"
                else:
                    origin = "dependency"
            finding = Finding(
                vulnerability=vid,
                purl=purl,
                package=vuln["PkgName"],
                version=vuln["InstalledVersion"],
                severity=severity,
                severity_source=vuln.get("SeveritySource") or None,
                status=status,
                fixed_version=vuln.get("FixedVersion") or None,
                title=vuln.get("Title") or None,
                description=vuln.get("Description") or None,
                cvss=_cvss(vuln.get("CVSS") or {}),
                cwe=tuple(vuln.get("CweIDs") or ()),
                published=vuln.get("PublishedDate") or None,
                primary_url=vuln.get("PrimaryURL") or None,
                refs=tuple(vuln.get("References") or ()),
                origin=origin,
            )
            # A pair listed twice collapses if the records are identical;
            # differing ones would leave the stored row up to report order.
            if findings.setdefault((vid, purl), finding) != finding:
                raise ReportError(f"{vid} in {purl} appears twice, differently")
    return sorted(findings.values())


def parse_config(text: str) -> list[CodeFinding]:
    """Every failed check in a `trivy config` report, keyed and sorted.

    Raises ReportError for anything but a Trivy JSON report of schema 2 and for
    a severity outside SEVERITIES.
    """
    try:
        report = json.loads(text)
    except json.JSONDecodeError as err:
        raise ReportError(f"not JSON: {err}") from err
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ReportError("not a Trivy JSON report: SchemaVersion is not 2")

    findings = []
    for result in report.get("Results", []):
        for check in result.get("Misconfigurations") or []:
            # Passed checks are listed only with --include-non-failures.
            if check.get("Status") != "FAIL":
                continue
            severity = check["Severity"].lower()
            if severity not in SEVERITIES:
                raise ReportError(f"{check['ID']} has severity {check['Severity']!r}")
            cause = check.get("CauseMetadata") or {}
            lines = (cause.get("Code") or {}).get("Lines") or []
            code = "\n".join(line["Content"] for line in lines if line.get("IsCause"))
            primary = check.get("PrimaryURL")
            refs = [primary] if primary else []
            refs += [url for url in check.get("References") or [] if url not in refs]
            findings.append(
                CodeFinding(
                    rule=check["ID"],
                    path=repo_path(result["Target"]),
                    # Trivy writes no line, or 0, for a check on the whole file.
                    start_line=cause.get("StartLine") or None,
                    end_line=cause.get("EndLine") or None,
                    severity=severity,
                    message=check.get("Message") or check["Title"],
                    title=check.get("Title") or None,
                    code=code or None,
                    refs=tuple(refs),
                )
            )
    return with_keys(findings)
