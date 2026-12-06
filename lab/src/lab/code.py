"""Findings about a place in Precogly's repository: a rule matched at a path.

Semgrep's SARIF (lab.tools.sarif) and Trivy's misconfiguration report
(lab.tools.trivy.parse_config) both become CodeFindings, stored in `code_finding`
(docs/design.md, "Code findings").
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, replace

from lab.job import Input

# Where Precogly's checkout is mounted in a job's container (see container.py).
SOURCE_MOUNT = f"/in/{Input.SOURCE}/"


@dataclass(frozen=True, order=True)
class CodeFinding:
    rule: str
    path: str
    # None for a finding about a whole file, such as a Dockerfile with no USER.
    start_line: int | None
    end_line: int | None
    severity: str
    message: str
    title: str | None = None
    # The matched code as the tool reported it.
    code: str | None = None
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    refs: tuple[str, ...] = ()
    # Set by with_keys; the finding's identity across runs.
    key: str = ""


def repo_path(uri: str) -> str:
    """`/in/precogly-source/backend/x.py`, or its file:// form, to `backend/x.py`.

    Any other path is returned as given.
    """
    path = uri.removeprefix("file://")
    return path.removeprefix(SOURCE_MOUNT) if path.startswith(SOURCE_MOUNT) else uri


def with_keys(findings: Iterable[CodeFinding]) -> list[CodeFinding]:
    """Each finding with its key, sorted.

    The key hashes the rule, the path, the code with its whitespace collapsed,
    and the finding's index among findings sharing those three, in line order.
    Lines are left out, so lines added above a finding do not change its key;
    the index tells apart the same code matched twice in one file.
    """
    ordered = sorted(findings, key=lambda f: (f.start_line or 0, f.end_line or 0))
    seen: dict[tuple[str, str, str], int] = {}
    keyed = []
    for finding in ordered:
        code = " ".join((finding.code or "").split())
        parts = (finding.rule, finding.path, code)
        index = seen.get(parts, 0)
        seen[parts] = index + 1
        digest = hashlib.sha256("\0".join([*parts, str(index)]).encode()).hexdigest()
        keyed.append(replace(finding, key=digest))
    return sorted(keyed)
