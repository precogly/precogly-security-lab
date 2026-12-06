"""ZAP's traditional JSON report, as `zap-baseline.py -J` writes it, to AppFindings.

One finding per alert, keyed by its `alertRef`, with the URLs it was raised on
kept beside it (docs/design.md, "App findings"). Per URL would make findings
churn: ZAP reports Vite's hashed bundles, whose names change with each build.

The report groups instances by site, alert name and risk, not by alertRef, so
one alertRef can head several entries: ZAP's CSRF rule raises the same ref at
medium and at informational. Entries sharing an alertRef merge into one
finding, at the highest risk among them, with every entry's URLs.
"""

from __future__ import annotations

import json
from dataclasses import replace
from urllib.parse import urlsplit, urlunsplit

from lab.app_finding import AppFinding

# ZAP's risk and confidence codes are constants in its core, Alert.RISK_* and
# Alert.CONFIDENCE_* (zaproxy v2.17.0, zap/src/main/java/org/parosproxy/paros/
# core/scanner/Alert.java at 8a1bff3). The report carries only the codes.
# Informational is its own severity rather than low: every tool surveyed keeps
# it as the lowest tier (docs/design.md, "App findings").
_SEVERITY = {"3": "high", "2": "medium", "1": "low", "0": "info"}
_CONFIDENCE = {
    "0": "false positive",
    "1": "low",
    "2": "medium",
    "3": "high",
    "4": "confirmed",
}


class ReportError(ValueError):
    """The report is not the traditional JSON report this module reads."""


def parse(report: str) -> list[AppFinding]:
    """Every alert in `report`, worst first, one per alertRef."""
    doc = json.loads(report)
    by_ref: dict[str, AppFinding] = {}
    for site in doc.get("site") or []:
        for alert in site.get("alerts") or []:
            finding = _finding(alert)
            seen = by_ref.get(finding.key)
            if seen is not None:
                worse, other = sorted((seen, finding), key=AppFinding.sort_key)
                finding = replace(worse, urls=tuple(sorted({*worse.urls, *other.urls})))
            by_ref[finding.key] = finding
    return sorted(by_ref.values(), key=AppFinding.sort_key)


def _finding(alert: dict[str, object]) -> AppFinding:
    key = alert.get("alertRef")
    if not key:
        # zap-baseline.py writes ZAP's older core report, unchecked for
        # alertRef, when an option turns its Automation Framework off
        # (--autooff, -n, --hook). Keying by plugin id instead would merge the
        # alerts alertRef tells apart.
        raise ReportError(
            f"alert {alert.get('name')!r} has no alertRef; run zap-baseline.py "
            "without the options that turn off its Automation Framework"
        )
    listed = alert.get("instances")
    instances = (
        [i for i in listed if isinstance(i, dict)] if isinstance(listed, list) else []
    )
    cwe = str(alert.get("cweid", ""))
    references = _paragraphs(alert.get("reference")) or ""
    return AppFinding(
        key=str(key),
        rule=str(key),
        title=str(alert["name"]),
        severity=_SEVERITY[str(alert["riskcode"])],
        confidence=_CONFIDENCE.get(str(alert.get("confidence"))),
        description=_paragraphs(alert.get("desc")),
        solution=_paragraphs(alert.get("solution")),
        other_info=_paragraphs(alert.get("otherinfo")),
        urls=tuple(sorted({_without_query(str(i["uri"])) for i in instances})),
        param=_first(instances, "param"),
        evidence=_first(instances, "evidence"),
        # ZAP writes -1 for an alert with no CWE.
        cwe=(f"CWE-{cwe}",) if cwe.isdigit() and cwe != "0" else (),
        # One reference per line of ZAP's text.
        refs=tuple(line for line in references.split("\n") if line),
    )


def _paragraphs(value: object) -> str | None:
    """Undo ZAP's legacyEscapeParagraph; None if empty.

    That function (zap-extensions, addOns/reports ReportHelper.java) wraps the
    text in `<p>...</p>` and turns each newline into `</p><p>`. It escapes
    nothing else, so a `<script>` or `&amp;` in the text is the text itself and
    is kept as it is. Text that itself contains `</p><p>` comes back with a
    newline there; the report cannot tell the two apart.
    """
    if not isinstance(value, str) or not value:
        return None
    text = value.removeprefix("<p>").removesuffix("</p>").replace("</p><p>", "\n")
    return text or None


def _without_query(uri: str) -> str:
    # The query and fragment can vary between runs (a cache-busting parameter),
    # which would make one page look like several.
    parts = urlsplit(uri)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _first(instances: list[dict[str, object]], field: str) -> str | None:
    """The first instance's non-empty `field`: an example, not every value."""
    return next((str(v) for i in instances if (v := i.get(field))), None)
