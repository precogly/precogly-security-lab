"""Precogly's code and images, for the jobs that scan them.

Most jobs need only the running instance's URL. Some need Precogly itself:
Semgrep scans the source, Trivy scans the Docker images, and the harness runs
inside the backend image. A job asks for these by name in `inputs`, and this
module produces them at the commit the instance runs: a checkout, and the
backend and frontend images, also saved as tar files. Each is built once per
commit and reused by later runs of the same commit. Semgrep's rules are an
input too, kept by the rules' own pinned commit.
"""

from __future__ import annotations

import json
from pathlib import Path

from lab.command import CommandRunner, docker, fs, git
from lab.container import built_image_ref
from lab.dockerfile import DockerfileError, base_image
from lab.job import Input
from lab.tools import semgrep_rules


class InputError(RuntimeError):
    """An input that cannot be prepared as it stands."""


# Built the way Precogly's AWS guide builds them in its compose file: the
# backend from the repository root with backend/Dockerfile, the frontend from
# ./frontend, both at target `prod`.
_IMAGES = (
    ("precogly-backend", Path(), Path("backend/Dockerfile")),
    ("precogly-frontend", Path("frontend"), Path("frontend/Dockerfile")),
)


def prune(runner: CommandRunner, sha: str, root: Path) -> None:
    """Delete every other commit's checkout, images and image files.

    Each deployed commit adds a checkout and a backend and frontend build, about
    0.3 GB of files and more in images, and nothing else removes them. Only the
    commit being run is kept: a run builds everything it needs from the
    instance's commit (docs/design.md, "Which commit it runs"), so an older
    commit's copies are used only by a rollback, which rebuilds them. Semgrep's
    rules are kept only at the commit lab pins. Run
    directories are kept; they are the record of past runs, and small.
    """
    cached = root / "inputs"
    if cached.is_dir():
        for path in sorted(cached.iterdir()):
            if path.name != sha:
                runner.run(fs.remove_tree(path))
    for name, _, _ in _IMAGES:
        repository = built_image_ref(name, sha).rpartition(":")[0]
        listed = runner.run(docker.list_images(repository)).stdout.split()
        stale = [ref for ref in listed if ref != built_image_ref(name, sha)]
        if stale:
            runner.run(docker.remove_images(stale))
    rules = root / "semgrep-rules"
    if rules.is_dir():
        keep = semgrep_rules.pinned().commit
        for path in sorted(rules.iterdir()):
            if path.name != keep:
                runner.run(fs.remove_tree(path))


def prepare(
    runner: CommandRunner, wanted: frozenset[Input], sha: str, root: Path
) -> dict[Input, Path]:
    """Make each wanted input exist under `root`, skipping what already does.

    Everything is keyed by the full SHA, so a later commit never reuses an
    earlier commit's checkout or images.
    """
    paths: dict[Input, Path] = {}
    if Input.RULES in wanted:
        paths[Input.RULES] = _semgrep_rules(runner, root)
    if not wanted & {Input.SOURCE, Input.IMAGES, Input.STACK}:
        return paths
    base = root / "inputs" / sha
    source = base / "precogly-source"

    # The images are built from the source, so either input needs it.
    if not (source / ".git").exists():
        runner.run(fs.mkdir(source))
        for command in git.checkout(sha, source):
            runner.run(command)
    if Input.SOURCE in wanted:
        paths[Input.SOURCE] = source

    # A stack runs the backend image, so it needs the images built, not saved.
    if wanted & {Input.IMAGES, Input.STACK}:
        images = base / "precogly-images"
        runner.run(fs.mkdir(images))
        for name, context, dockerfile in _IMAGES:
            ref = built_image_ref(name, sha)
            if not docker.image_exists(runner, ref):
                runner.run(
                    docker.build(
                        source / context,
                        dockerfile=source / dockerfile,
                        target="prod",
                        tag=ref,
                    )
                )
            # Saved for jobs that scan images as files (trivy image --input).
            tar = images / f"{name.removeprefix('precogly-')}.tar"
            if Input.IMAGES in wanted and not tar.exists():
                runner.run(docker.save(ref, tar))
            layers = base_layers_path(images, name)
            if Input.IMAGES in wanted and not layers.exists():
                found = _base_layers(runner, source / dockerfile, ref)
                runner.run(fs.write_text(layers, json.dumps(found)))
        if Input.IMAGES in wanted:
            paths[Input.IMAGES] = images

    return paths


def _semgrep_rules(runner: CommandRunner, root: Path) -> Path:
    """Semgrep's pinned rules, laid out as lab.tools.semgrep_rules describes.

    Built under another name and moved into place when complete, so a run
    stopped partway leaves no directory a later run would take for the whole
    set. The clone is deleted once its files are copied.
    """
    rules = semgrep_rules.pinned()
    base = root / "semgrep-rules" / rules.commit
    laid_out = base / "rules"
    if laid_out.exists():
        return laid_out
    clone = base / "clone"
    partial = base / "rules.partial"
    runner.run(fs.remove_tree(base))
    runner.run(fs.mkdir(clone))
    for command in git.checkout(rules.commit, clone, rules.repository):
        runner.run(command)
    for path in rules.files:
        runner.run(fs.install(clone / path, partial / semgrep_rules.nested(path)))
    runner.run(fs.move(partial, laid_out))
    runner.run(fs.remove_tree(clone))
    return laid_out


def base_layers_path(images: Path, name: str) -> Path:
    """Where `prepare` records the base image's layers for one built image."""
    return images / f"{name.removeprefix('precogly-')}.base-layers.json"


def _base_layers(runner: CommandRunner, dockerfile: Path, ref: str) -> list[str]:
    """The diff IDs of the layers `ref` took from its Dockerfile's base image.

    Read while the base is still the image the build used: Docker keeps the
    tag the build pulled. A later pull of the same tag moves it to other
    layers, so the base's layers are checked against the built image's own,
    which start with them.
    """
    text = fs.read_text(runner, dockerfile, assume="FROM scratch AS prod\n")
    try:
        base = base_image(text, "prod")
    except DockerfileError as err:
        raise InputError(f"{dockerfile}: {err}") from err
    from_base = json.loads(runner.run(docker.image_layers(base)).stdout)
    built = json.loads(runner.run(docker.image_layers(ref)).stdout)
    if built[: len(from_base)] != from_base:
        raise InputError(
            f"{ref} does not start with {base}'s layers, so {base} has been "
            f"pulled again since the build; remove {ref} and run again to rebuild it"
        )
    layers: list[str] = from_base
    return layers
