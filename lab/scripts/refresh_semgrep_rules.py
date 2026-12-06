"""Rewrite lab/src/lab/semgrep-rules.toml from the registry's p/default.

Fetches the ruleset as the registry serves it today, clones semgrep-rules at
its head, and records which of its files hold p/default's rules. The rules
themselves stay out of this repository; see docs/design.md, "Semgrep's rules".

    lab/.venv/bin/python lab/scripts/refresh_semgrep_rules.py
"""

from __future__ import annotations

import datetime
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

REPOSITORY = "https://github.com/semgrep/semgrep-rules.git"
RULESET = "p/default"
OUTPUT = Path(__file__).resolve().parents[1] / "src" / "lab" / "semgrep-rules.toml"

# A rule's id line, at the top level of a rules file or indented under `rules:`.
# The registry's own YAML puts every id at column 0, as `- id: <id>`.
_RULE_ID = re.compile(r"^\s{0,4}- id:\s*['\"]?([A-Za-z0-9_.\-]+)", re.MULTILINE)


def registry_ids() -> list[str]:
    url = f"https://semgrep.dev/c/{RULESET}"
    with urllib.request.urlopen(url, timeout=60) as response:
        text: str = response.read().decode()
    return sorted(set(_RULE_ID.findall(text)))


def clone(dest: Path) -> str:
    subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", REPOSITORY, str(dest)], check=True
    )
    head = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return head.stdout.strip()


def rule_files(repo: Path) -> dict[str, str]:
    """Registry id, lowercased, to the file that defines it.

    The registry names a rule by its file's path with dots for slashes and no
    extension, then the rule's id. It lowercases some ids (`X509-...` in the
    file is `x509-...` in the registry), so the match ignores case.
    """
    found: dict[str, str] = {}
    for path in sorted(repo.rglob("*")):
        relative = path.relative_to(repo)
        if (
            path.suffix not in (".yaml", ".yml")
            or ".test." in path.name
            or any(part.startswith(".") for part in relative.parts)
        ):
            continue
        prefix = ".".join(relative.with_suffix("").parts)
        for rule in _RULE_ID.findall(path.read_text(errors="replace")):
            found[f"{prefix}.{rule}".lower()] = relative.as_posix()
    return found


def toml_list(name: str, values: list[str]) -> str:
    lines = "".join(f'  "{v}",\n' for v in values)
    return f"{name} = [\n{lines}]\n"


def main() -> int:
    wanted = registry_ids()
    with tempfile.TemporaryDirectory() as tmp:
        commit = clone(Path(tmp) / "semgrep-rules")
        files = rule_files(Path(tmp) / "semgrep-rules")
    placed = sorted({files[i.lower()] for i in wanted if i.lower() in files})
    missing = [i for i in wanted if i.lower() not in files]

    OUTPUT.write_text(
        "# Written by lab/scripts/refresh_semgrep_rules.py; do not edit by hand.\n"
        "# The files in semgrep-rules that held p/default's rules on `refreshed`.\n"
        "# `missing` lists p/default's rules found in no file there.\n"
        f'repository = "{REPOSITORY}"\n'
        f'commit = "{commit}"\n'
        f'ruleset = "{RULESET}"\n'
        f"refreshed = {datetime.date.today().isoformat()}\n"
        + toml_list("missing", missing)
        + toml_list("files", placed)
    )
    print(
        f"{RULESET}: {len(wanted)} rules; {len(wanted) - len(missing)} in "
        f"{len(placed)} files at {commit[:7]}; {len(missing)} missing",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
