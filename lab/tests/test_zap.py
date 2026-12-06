"""Parsing ZAP's traditional JSON report into app findings.

The fixture is ZAP 2.17.0's whole report on Precogly 27d8ae2, unedited, so a ZAP
upgrade that changes the format fails here: 15 alerts on one site, four of them
from the CSP rule (10055) with their own alertRefs, three informational.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lab.tools.zap import ReportError, parse

FIXTURE = Path(__file__).parent / "fixtures" / "zap-baseline.json"
SITE = "https://precogly.benchshed.com"


def _report(*alerts: dict[str, object]) -> str:
    return json.dumps({"site": [{"@name": SITE, "alerts": list(alerts)}]})


def _alert(ref: str, risk: str, *uris: str, **fields: str) -> dict[str, object]:
    return {
        "pluginid": ref.split("-")[0],
        "alertRef": ref,
        "name": f"alert {ref}",
        "riskcode": risk,
        "confidence": "2",
        "instances": [{"uri": u, "param": "", "evidence": ""} for u in uris],
        **fields,
    }


def test_one_finding_per_alert_ref_worst_first() -> None:
    findings = parse(FIXTURE.read_text())
    assert len(findings) == 15
    assert [f.severity for f in findings].count("info") == 3
    assert findings[0].severity == "medium"
    assert {f.key for f in findings if f.key.startswith("10055-")} == {
        "10055-13",
        "10055-4",
        "10055-5",
        "10055-6",
    }


def test_text_and_references_lose_only_zaps_paragraph_markup() -> None:
    csp = next(f for f in parse(FIXTURE.read_text()) if f.key == "10055-4")
    assert csp.title == "CSP: Wildcard Directive"
    assert csp.confidence == "high"
    assert csp.cwe == ("CWE-693",)
    assert csp.refs[0] == "https://www.w3.org/TR/CSP/"
    assert csp.description is not None and "<p>" not in csp.description
    assert csp.urls == tuple(sorted(csp.urls)) and SITE in csp.urls


def test_html_in_the_text_is_kept_as_text() -> None:
    # ZAP escapes nothing but its paragraph breaks, so these are the text.
    desc = "<p>A <script> tag &amp; more</p><p>second line</p>"
    (f,) = parse(_report(_alert("10000-1", "1", SITE, desc=desc)))
    assert f.description == "A <script> tag &amp; more\nsecond line"


def test_entries_sharing_an_alert_ref_merge_at_the_higher_risk() -> None:
    # ZAP's CSRF rule raises one ref at medium on one page and at
    # informational on another; the report lists them as two entries.
    info = _alert("10202-1", "0", f"{SITE}/login")
    medium = _alert("10202-1", "2", f"{SITE}/settings")
    (f,) = parse(_report(info, medium))
    assert f.severity == "medium"
    assert f.urls == (f"{SITE}/login", f"{SITE}/settings")


def test_urls_drop_query_and_fragment() -> None:
    (f,) = parse(_report(_alert("10000-1", "1", f"{SITE}/a?v=1", f"{SITE}/a?v=2#top")))
    assert f.urls == (f"{SITE}/a",)


def test_an_alert_without_a_cwe_has_none() -> None:
    (f,) = parse(_report(_alert("10000-1", "1", SITE, cweid="-1")))
    assert f.cwe == ()


def test_a_report_without_alert_refs_is_refused() -> None:
    alert = _alert("10000-1", "1", SITE)
    del alert["alertRef"]
    with pytest.raises(ReportError, match="no alertRef"):
        parse(_report(alert))
