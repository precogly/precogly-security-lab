"""Semgrep's rules at the commit lab pins, laid out to keep the registry's ids.

`semgrep-rules.toml` names a commit of semgrep/semgrep-rules and the files that
held p/default's rules; scripts/refresh_semgrep_rules.py writes it. The box
clones that commit and copies each file into a directory named after it:

```text
clone/python/lang/security/audit/logging/logger-credential-leak.yaml
rules/python/lang/security/audit/logging/logger-credential-leak/logger-credential-leak.yaml
```

Semgrep names a local rule by its directory, relative to the working
directory, then its id. The registry puts the file's name between the two, so
the extra directory makes the local name the registry's:
`python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure`.
Rule ids are part of a code finding's key, so a run that named them otherwise
would show every finding as gone and new again.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from functools import cached_property
from importlib.resources import files
from pathlib import PurePosixPath


@dataclass(frozen=True)
class PinnedRules:
    repository: str
    commit: str
    # Paths in the repository, such as `python/flask/security/open-redirect.yaml`.
    files: tuple[str, ...]

    def source_url(self, rule_id: str) -> str | None:
        """The file defining `rule_id` on GitHub at the pinned commit.

        None for a rule from no pinned file, which a run of these rules does not
        report.
        """
        stem = rule_id.rpartition(".")[0]
        path = self._file_by_stem.get(stem)
        if path is None:
            return None
        web = self.repository.removesuffix(".git")
        return f"{web}/blob/{self.commit}/{path}"

    @cached_property
    def _file_by_stem(self) -> dict[str, str]:
        return {".".join(PurePosixPath(f).with_suffix("").parts): f for f in self.files}


def pinned() -> PinnedRules:
    with (files("lab.tools") / "semgrep-rules.toml").open("rb") as f:
        raw = tomllib.load(f)
    return PinnedRules(
        repository=raw["repository"], commit=raw["commit"], files=tuple(raw["files"])
    )


def nested(path: str) -> PurePosixPath:
    """Where a rule file goes in the layout: `a/b/c.yaml` to `a/b/c/c.yaml`."""
    file = PurePosixPath(path)
    return file.parent / file.stem / file.name
