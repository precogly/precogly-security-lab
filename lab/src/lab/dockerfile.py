"""The base image a Dockerfile's target stage is built from.

A finding's origin (docs/design.md, "The findings store", item 9) depends on
which of an image's layers came from its base image. The base is the image the
target stage starts from, reached by following `FROM <stage>` through earlier
stages: Precogly's backend builds `prod` from `base`, which is
`FROM python:3.12-slim AS base`, so its base image is `python:3.12-slim`.

This reads only `FROM` lines. A `FROM` naming its image through an `ARG`
(`FROM ${BASE}`) raises rather than guess what the build used.
"""

from __future__ import annotations

import re

_FROM = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(?P<image>\S+)(?:\s+AS\s+(?P<stage>\S+))?\s*$",
    re.IGNORECASE,
)


class DockerfileError(ValueError):
    """A Dockerfile whose base image this module cannot name."""


def base_image(text: str, target: str) -> str:
    """The image `target`'s chain of stages starts from.

    Raises DockerfileError when `target` is not a stage, when the chain names an
    image through an ARG, or when stages refer to each other in a loop.
    """
    stages: dict[str, str] = {}
    for line in text.splitlines():
        match = _FROM.match(line)
        if match and match["stage"]:
            # Stage names are case-insensitive, as in Docker.
            stages[match["stage"].lower()] = match["image"]

    if target.lower() not in stages:
        raise DockerfileError(f"no stage named {target!r}")
    name = target
    seen: set[str] = set()
    while name.lower() in stages:
        if name.lower() in seen:
            raise DockerfileError(f"stages form a loop at {name!r}")
        seen.add(name.lower())
        name = stages[name.lower()]
        if "$" in name:
            raise DockerfileError(f"FROM {name} names its image through an ARG")
    return name
