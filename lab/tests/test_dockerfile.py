import pytest

from lab.dockerfile import DockerfileError, base_image

# The FROM lines of Precogly's backend/Dockerfile and frontend/Dockerfile at
# 27d8ae2. The one RUN and one COPY line stand in for the steps left out, which
# base_image skips.
BACKEND = """\
FROM python:3.12-slim AS base
RUN apt-get update
FROM base AS dev
FROM base AS prod
"""
FRONTEND = """\
FROM node:22-alpine AS dev
FROM node:22-alpine AS build
FROM nginx:alpine AS prod
COPY --from=build /app/dist /usr/share/nginx/html
"""


def test_follows_stages_to_the_image() -> None:
    assert base_image(BACKEND, "prod") == "python:3.12-slim"
    assert base_image(FRONTEND, "prod") == "nginx:alpine"


def test_reads_flags_and_case_as_docker_does() -> None:
    text = "from --platform=$BUILDPLATFORM debian:13 as Build\nFROM build AS prod\n"
    assert base_image(text, "prod") == "debian:13"


def test_refuses_an_image_named_through_an_arg() -> None:
    with pytest.raises(DockerfileError, match="ARG"):
        base_image("ARG BASE=python:3.12\nFROM ${BASE} AS prod\n", "prod")


def test_refuses_a_missing_stage() -> None:
    with pytest.raises(DockerfileError, match="no stage"):
        base_image(BACKEND, "release")
