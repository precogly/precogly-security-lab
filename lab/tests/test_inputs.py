"""The input cache: only the commit being run is kept."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from fake import FakeRunner
from test_dockerfile import BACKEND, FRONTEND

from lab import inputs
from lab.command import DryRunRunner
from lab.inputs import InputError
from lab.job import Input
from lab.tools import semgrep_rules

SHA = "94dd831e710fe11d7f344d0cddee3003c8819f2f"
OLD = "1111111111111111111111111111111111111111"


def cached(root: Path) -> FakeRunner:
    for sha in (SHA, OLD):
        (root / "inputs" / sha / "precogly-images").mkdir(parents=True)
    box = FakeRunner()
    for name in ("precogly-backend", "precogly-frontend"):
        box.on(
            "docker",
            "image",
            "ls",
            "--format",
            "{{.Repository}}:{{.Tag}}",
            f"lab/{name}",
            stdout=f"lab/{name}:{SHA}\nlab/{name}:{OLD}\n",
        )
    return box


def test_only_other_commits_are_deleted(tmp_path: Path) -> None:
    box = cached(tmp_path)
    inputs.prune(box, SHA, tmp_path)

    assert ("rm", "-rf", "--", str(tmp_path / "inputs" / OLD)) in box.argvs()
    removed = [a for a in box.argvs() if a[:3] == ("docker", "image", "rm")]
    assert removed == [
        ("docker", "image", "rm", f"lab/precogly-backend:{OLD}"),
        ("docker", "image", "rm", f"lab/precogly-frontend:{OLD}"),
    ]
    assert not any(SHA in arg for a in removed for arg in a)
    assert not any(a[:2] == ("rm", "-rf") and SHA in a[-1] for a in box.argvs())


def test_nothing_cached_is_nothing_to_do(tmp_path: Path) -> None:
    box = FakeRunner()
    inputs.prune(box, SHA, tmp_path)
    assert not [a for a in box.argvs() if a[0] == "rm" or a[2] == "rm"]


def test_a_dry_run_prints_the_deletions_and_makes_none(tmp_path: Path) -> None:
    box, out = cached(tmp_path), io.StringIO()
    inputs.prune(DryRunRunner(box, out), SHA, tmp_path)

    # The listings are reads, so they ran; the deletions are writes, so only shown.
    assert all(a[:3] == ("docker", "image", "ls") for a in box.argvs())
    assert f"would run: rm -rf -- {tmp_path / 'inputs' / OLD}" in out.getvalue()
    assert f"lab/precogly-backend:{OLD}" in out.getvalue()
    assert (tmp_path / "inputs" / OLD).is_dir()


# What docker reports for the backend's base image and for the backend built
# on it. The layer IDs are shortened; only their order and overlap matter.
PYTHON = ["sha256:debian", "sha256:python"]
BUILT = [*PYTHON, "sha256:apt-get", "sha256:uv-sync"]


def built(root: Path, backend_layers: list[str]) -> FakeRunner:
    """A box where Precogly's source and images exist at SHA."""
    source = root / "inputs" / SHA / "precogly-source"
    (source / ".git").mkdir(parents=True)
    box = FakeRunner()
    box.on("cat", str(source / "backend/Dockerfile"), stdout=BACKEND)
    box.on("cat", str(source / "frontend/Dockerfile"), stdout=FRONTEND)
    layers = ("docker", "image", "inspect", "--format", "{{json .RootFS.Layers}}")
    box.on(*layers, "python:3.12-slim", stdout=json.dumps(PYTHON))
    box.on(*layers, f"lab/precogly-backend:{SHA}", stdout=json.dumps(backend_layers))
    box.on(*layers, "nginx:alpine", stdout='["sha256:alpine"]')
    box.on(*layers, f"lab/precogly-frontend:{SHA}", stdout='["sha256:alpine"]')
    return box


def test_the_base_images_layers_are_recorded_beside_each_image(tmp_path: Path) -> None:
    box = built(tmp_path, BUILT)
    paths = inputs.prepare(box, frozenset({Input.IMAGES}), SHA, tmp_path)

    written = {c.argv[1]: c.stdin for c in box.commands if c.argv[0] == "tee"}
    backend = inputs.base_layers_path(paths[Input.IMAGES], "precogly-backend")
    assert written[str(backend)] == json.dumps(PYTHON)


def test_a_base_pulled_again_since_the_build_is_refused(tmp_path: Path) -> None:
    # python:3.12-slim now names other layers than the ones the build used.
    box = built(tmp_path, ["sha256:older-debian", *BUILT[1:]])
    with pytest.raises(InputError, match="pulled again"):
        inputs.prepare(box, frozenset({Input.IMAGES}), SHA, tmp_path)


def test_semgrep_rules_are_laid_out_once_and_alone(tmp_path: Path) -> None:
    rules = semgrep_rules.pinned()
    base = tmp_path / "semgrep-rules" / rules.commit
    box = FakeRunner()
    paths = inputs.prepare(box, frozenset({Input.RULES}), SHA, tmp_path)

    assert paths == {Input.RULES: base / "rules"}
    argvs = box.argvs()
    # Precogly is not checked out for a job that needs only the rules.
    assert not any("precogly" in arg for argv in argvs for arg in argv)
    assert (
        "git",
        "-C",
        str(base / "clone"),
        "remote",
        "add",
        "origin",
        rules.repository,
    ) in argvs
    copies = [a for a in argvs if a[0] == "install"]
    assert len(copies) == len(rules.files)
    # The layout appears under its own name only once every file is copied.
    move = (
        "mv",
        "--no-target-directory",
        "--",
        str(base / "rules.partial"),
        str(base / "rules"),
    )
    assert argvs.index(move) > argvs.index(copies[-1])

    (base / "rules").mkdir(parents=True)
    again = FakeRunner()
    inputs.prepare(again, frozenset({Input.RULES}), SHA, tmp_path)
    assert again.argvs() == []


def test_semgrep_rules_at_other_commits_are_deleted(tmp_path: Path) -> None:
    keep = semgrep_rules.pinned().commit
    for commit in (keep, OLD):
        (tmp_path / "semgrep-rules" / commit).mkdir(parents=True)
    box = FakeRunner()
    inputs.prune(box, SHA, tmp_path)
    removed = [a[-1] for a in box.argvs() if a[:2] == ("rm", "-rf")]
    assert removed == [str(tmp_path / "semgrep-rules" / OLD)]
