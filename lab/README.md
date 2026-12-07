# lab

The one way scans run in the lab: `lab run` starts a scan job against the
Precogly instance and keeps its report. It runs on the scanner box.

```text
lab jobs                    list jobs; fail on any that do not load
lab run <job>... | --all    run jobs; print where each report is
lab run <job> --dry-run     read the real address and commit; print every change a
                            run would make; make none
lab run --all --remote      from a laptop: run on the scanner box, and follow it
lab run --remote --attach   follow the scanner box's run in progress
lab run --remote --stop     stop it, clean up, and report anything left behind
lab worker                  on the scanner box: run what the findings app's Run
                            button asks for (a systemd service there)
```

Jobs reach the target at `https://precogly.benchshed.com`, which only the
scanner box resolves to the instance's private address. Anywhere else the name
is Cloudflare's, so `lab run` refuses to start there.

A run's files land in `/var/lib/lab/runs/<run-id>/<job>/` on the scanner box:
the report, the container's `job.log`, and `meta.json` with the status, exit
code, the report's path and how many findings were stored. A job with a
`findings` parser also writes its findings to the store on the findings box,
in one transaction; the others' reports stay on the box only.

## Adding a job

A job is a TOML file in `src/lab/jobs/`. The contract every job gets, and the
reasoning behind it, is in [`docs/design.md`](../docs/design.md#the-scanner-box-and-lab).

```toml
name      = "zap-baseline"                     # must match the file name
title     = "Site"                             # what it looks at, in the app
tool      = "ZAP"                              # the scanner, shown beside the title
section   = "app"                              # the app's tab: image (SCA), code (SAST),
                                               # iac (IaC) or app (DAST)
image     = "ghcr.io/zaproxy/zaproxy:2.17.0"   # a pinned tag or digest
out_mount = "/zap/wrk"                         # optional; default /out
command   = ["zap-baseline.py", "-t", "{target_url}", "-J", "report.json"]
report    = "report.json"                      # relative to out_mount
timeout   = "30m"                              # optional; default 1h
# inputs  = ["precogly-images"]                # built from Precogly at the run's commit
# assets  = "harness"                          # lab/src/lab/<name>, mounted at /job
# secrets = ["anthropic-api-key"]              # from precogly-seclab/jobs/ in Secrets Manager
# scans_image = "precogly-backend"             # labels image findings with the commit
# findings = "zap"                             # parse the report into the findings store
```

The report is SARIF for code findings, Trivy's JSON for image findings (SARIF loses
which package; CycloneDX loses Trivy's severity), or a tool's own format such as
ZAP's JSON. `findings` names the parser: `trivy` for image findings,
`trivy-config` and `semgrep` for code findings, `zap` for findings about the
running site. A new format needs a reader in `src/lab/tools/`. Check the job
loads with `lab jobs`, and see exactly what it would run with
`lab run <job> --dry-run`.

## How it is built

```text
src/lab/
  main.py        the CLI
  job.py         job definitions and their validation
  target.py      the target definition (targets/pentest.toml)
  container.py   the `docker run` every job gets
  inputs.py      Precogly's source and images, for jobs that scan them
  dockerfile.py  the base image a Dockerfile builds from, for a finding's origin
  run.py         one run: jobs, report checks, meta.json
  events.py      the events a run writes as it goes, versioned
  remote.py      lab run --remote: the lab-run unit on the box, and following it
  progress.py    drawing a run's events, live on a terminal
  worker.py      lab worker: runs requested in the findings app, and their events
  store.py       writing a report's findings to the store, with psycopg's COPY
  code.py        code findings, from semgrep and trivy-config
  app_finding.py findings about the running site, from ZAP
  tools/         each scanner's report reader, and Semgrep's pinned rules
  jobs/          one TOML file per job
  stacks/        a throwaway Precogly for one job, on a network with no way out
  command/       every process lab starts, as a READ or a WRITE, and the runners
                 that perform them; --dry-run performs the reads and prints the
                 writes
  harness/       the cross-tenant harness
```

## Development

```bash
uv sync
uv run pytest          # tests
uv run ruff check .    # lint
uv run ruff format .   # format
uv run mypy src tests  # type-check (strict)
```
