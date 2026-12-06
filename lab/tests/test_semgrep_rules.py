"""The pinned Semgrep rules: the shipped list, the layout, and rule links."""

from __future__ import annotations

from pathlib import PurePosixPath

from lab.tools import semgrep_rules
from lab.tools.semgrep_rules import PinnedRules

RULES = PinnedRules(
    repository="https://github.com/semgrep/semgrep-rules.git",
    commit="8eb1ac1eaf0926a8b0434a68552f74edcda40db4",
    files=(
        "python/lang/security/audit/logging/logger-credential-leak.yaml",
        "dockerfile/security/missing-user.yaml",
    ),
)


def test_a_file_moves_into_a_directory_named_after_it() -> None:
    # Semgrep then names its rules
    # python.lang.security.audit.logging.logger-credential-leak.<rule>, as the
    # registry does.
    assert semgrep_rules.nested(RULES.files[0]) == PurePosixPath(
        "python/lang/security/audit/logging/logger-credential-leak/"
        "logger-credential-leak.yaml"
    )


def test_a_rule_links_its_file_at_the_pinned_commit() -> None:
    rule = (
        "python.lang.security.audit.logging.logger-credential-leak."
        "python-logger-credential-disclosure"
    )
    assert RULES.source_url(rule) == (
        "https://github.com/semgrep/semgrep-rules/blob/"
        "8eb1ac1eaf0926a8b0434a68552f74edcda40db4/"
        "python/lang/security/audit/logging/logger-credential-leak.yaml"
    )
    assert RULES.source_url("solidity.security.erc721-reentrancy.x") is None


def test_the_shipped_list_lays_out_without_collisions() -> None:
    pinned = semgrep_rules.pinned()
    assert len(pinned.commit) == 40
    assert all(f.endswith((".yaml", ".yml")) for f in pinned.files)
    laid_out = [semgrep_rules.nested(f) for f in pinned.files]
    assert len(set(laid_out)) == len(laid_out)
