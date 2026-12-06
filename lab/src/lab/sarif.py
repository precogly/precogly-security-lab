"""Semgrep's SARIF report, as one CodeFinding per result.

Semgrep's SARIF has no usable fingerprint: `matchBasedId/v1` reads "requires
login" unless the scan is logged in to Semgrep's service, so identity is
computed by lab.code.with_keys from the parts Semgrep's fingerprint would hash.
"""

from __future__ import annotations

import json
import re
from typing import Any

from lab.code import CodeFinding, repo_path, with_keys

# SARIF levels to the store's severities, as Semgrep maps its own ERROR,
# WARNING and INFO to high, medium and low.
LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "unknown"}

# A markdown link's target, for the references in a rule's help text.
_LINK = re.compile(r"\]\((https?://[^)\s]+)\)")


class SarifError(ValueError):
    """A report that is not Semgrep SARIF this parser can read."""


def parse(text: str) -> list[CodeFinding]:
    """Every result in the report, keyed and sorted.

    Raises SarifError for anything but a SARIF 2.1.0 report with one run, and
    for a result with no location or an unknown level.
    """
    try:
        doc: Any = json.loads(text)
    except json.JSONDecodeError as err:
        raise SarifError(f"not JSON: {err}") from err
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        raise SarifError("not a SARIF 2.1.0 report")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise SarifError("expected one run, as Semgrep writes")
    run = runs[0]
    rules = {rule["id"]: rule for rule in run["tool"]["driver"].get("rules", [])}

    findings = []
    for result in run.get("results", []):
        rule_id = result["ruleId"]
        rule = rules.get(rule_id, {})
        # A result's own level overrides its rule's default. When neither sets
        # one, SARIF's default is warning.
        level = result.get("level") or rule.get("defaultConfiguration", {}).get(
            "level", "warning"
        )
        if level not in LEVELS:
            raise SarifError(f"{rule_id} has level {level!r}")
        locations = result.get("locations") or []
        if not locations:
            raise SarifError(f"{rule_id} has no location")
        physical = locations[0]["physicalLocation"]
        region = physical.get("region", {})
        tags = rule.get("properties", {}).get("tags", [])
        help_text = rule.get("help", {}).get("markdown", "")
        refs = [rule["helpUri"]] if "helpUri" in rule else []
        refs += [url for url in _LINK.findall(help_text) if url not in refs]
        findings.append(
            CodeFinding(
                rule=rule_id,
                path=repo_path(physical["artifactLocation"]["uri"]),
                start_line=region.get("startLine"),
                end_line=region.get("endLine"),
                severity=LEVELS[level],
                message=result["message"]["text"],
                code=region.get("snippet", {}).get("text"),
                # "CWE-532: Insertion of ..." to "CWE-532".
                cwe=tuple(t.split(":")[0] for t in tags if t.startswith("CWE-")),
                # "OWASP-A09:2021 - Security ..." to "A09:2021".
                owasp=tuple(
                    t.removeprefix("OWASP-").split(" ")[0]
                    for t in tags
                    if t.startswith("OWASP-")
                ),
                refs=tuple(refs),
            )
        )
    return with_keys(findings)
