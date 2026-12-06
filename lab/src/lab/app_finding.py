"""Findings about the running Precogly: a rule raised against its responses.

ZAP's report (lab.tools.zap) becomes AppFindings, stored in `app_finding`
(docs/design.md, "App findings").
"""

from __future__ import annotations

from dataclasses import dataclass

# Worst first, for sorting. `info` is ZAP's informational level, below low.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")


@dataclass(frozen=True)
class AppFinding:
    # The finding's identity across runs: ZAP's alertRef.
    key: str
    rule: str
    title: str
    severity: str
    # The tool's confidence in the finding, in its own words; None if it gives none.
    confidence: str | None
    description: str | None
    solution: str | None
    other_info: str | None
    # The pages the rule was raised on, without query or fragment, sorted.
    urls: tuple[str, ...]
    # One instance's parameter and evidence, as an example of the rest.
    param: str | None
    evidence: str | None
    cwe: tuple[str, ...] = ()
    refs: tuple[str, ...] = ()

    def sort_key(self) -> tuple[int, str]:
        return (SEVERITY_ORDER.index(self.severity), self.key)
