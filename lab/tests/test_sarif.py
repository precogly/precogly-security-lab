"""Tests that prepare() rewrites source paths to repository paths and sets the
job's name as each run's category."""

from __future__ import annotations

import json

import pytest

from lab.sarif import SarifError, prepare


def semgrep_report(uri: str) -> str:
    location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    result = {"ruleId": "r", "locations": [location]}
    run = {"tool": {"driver": {"name": "Semgrep"}}, "results": [result]}
    return json.dumps({"runs": [run]})


def first_uri(doc: dict[str, object]) -> object:
    run = doc["runs"][0]  # type: ignore[index]
    return run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]


# A path that depends on where the source was mounted would change between
# runs, so every finding would count as new.
@pytest.mark.parametrize(
    "uri",
    ["/in/precogly-source/backend/app.py", "file:///in/precogly-source/backend/app.py"],
)
def test_source_paths_become_repository_paths(uri: str) -> None:
    doc = prepare(semgrep_report(uri), "semgrep")
    assert first_uri(doc) == "backend/app.py"
    assert doc["runs"][0]["automationDetails"] == {"id": "semgrep/"}


def test_a_path_outside_the_source_is_left_alone() -> None:
    doc = prepare(semgrep_report("/usr/lib/python3/site.py"), "semgrep")
    assert first_uri(doc) == "/usr/lib/python3/site.py"


@pytest.mark.parametrize("report", ["not json", "[]", '{"runs": []}'])
def test_anything_but_sarif_is_refused(report: str) -> None:
    with pytest.raises(SarifError):
        prepare(report, "semgrep")
