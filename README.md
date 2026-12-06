# Precogly security lab

A private copy of [Precogly](https://github.com/precogly/precogly) on AWS that its
core team attacks on purpose. Scanners run against it from a box beside it, and
every finding lands in a store the team reads in a browser.

![The findings app on a trivy-backend run: 899 findings, 702 of them from packages Precogly's Dockerfile installs](docs/images/findings-app.png)

Precogly is deployed the way its own AWS guide deploys it, so what a scanner finds
is what a user's install would have. Nothing in AWS accepts a connection from the
internet: people come in through Cloudflare Access, the operator's shell goes over
SSM, and scanners reach the target over the VPC.

It isn't a way to host Precogly ([#66][66]).

## Contents

- [What's in it](#whats-in-it)
- [Getting in](#getting-in)
- [Running a scan](#running-a-scan)
- [Reading the findings](#reading-the-findings)
- [The scans](#the-scans)
- [Adding a person](#adding-a-person)
- [Development](#development)

## What's in it

Three boxes in one AWS network:

```text
  core team ── browser, emailed PIN ──► Cloudflare Access ── tunnel ──┐
                                                                      ▼
  ┌─ VPC ──────────────────────────────────────────────────────────────────┐
  │  findings box                         precogly box                     │
  │  cloudflared ─────── :443 ──────────► Precogly at main, two seeded     │
  │  findings app, Postgres store         organizations, Caddy             │
  │       ▲                                    ▲                           │
  │       │ :5432, insert only                 │ :443, directly            │
  │  scanner box ──────────────────────────────┘                           │
  │  lab, and every scan in its own container                              │
  └────────────────────────────────────────────────────────────────────────┘
  operator ── ssh scanner ── SSM Session Manager ──► any box
```

| box | runs | reached by |
|---|---|---|
| precogly | Precogly at the latest commit on `main`, seeded with two organizations so cross-tenant access can be tested | people through Access; scanners directly inside the VPC |
| scanner | `lab` and every scan, each in its own container | the operator, with `ssh scanner` |
| findings | the Cloudflare tunnel, the findings store and the findings app | people through Access; the scanner box, to store findings |

## Getting in

| what | where |
|---|---|
| Precogly | <https://precogly.benchshed.com>, then `admin@precogly.dev` / `admin123` (or `analyst@`, `contoso@`) |
| Findings | <https://findings.benchshed.com> |

Both ask for your email and send a one-time PIN. Cloudflare lets in only the
addresses on the `lab-core-team` list. People see Cloudflare's TLS; scanners see
Caddy's, so a TLS or header issue found in the browser has to be reproduced from
the scanner box before it counts.

## Running a scan

Set up `ssh scanner` and install `lab` on your laptop
([`docs/setup.md`](docs/setup.md), steps 3 and 6), then:

```console
$ lab jobs
$ lab run --remote trivy-backend
scanner box: lab at 6ecffe61c76e
run 20261206T054121Z-891a2d7, Precogly at 891a2d7
  ✓ trivy-backend    ok · report.json · 898 stored (0m28s)
```

The run happens on the scanner box, at the commit of `lab` installed there, so
closing the laptop stops only the display.

| command | does |
|---|---|
| `lab jobs` | list the scans, and fail on any that do not load |
| `lab run --remote <job>...` | run scans on the scanner box and follow them |
| `lab run --remote --all` | run every scan |
| `lab run --remote --attach` | follow the run in progress, from its start |
| `lab run --remote --stop` | stop it; the job running then stores nothing |
| `lab run <job> --dry-run` | print every change a run would make, and make none |

One run goes at a time. A second `--remote` says whose run is going and since
when.

## Reading the findings

The findings app has a tab per job, and each opens on the job's latest run; the
picker beside the job's name lists earlier runs. The URL names the job and run,
so a link opens the same view. For a run it shows:

| part | what it shows |
|---|---|
| severity tiles | counts per severity; click one to filter |
| fix available | package jobs: findings whose package has a fixed version |
| new and gone | findings missing from the job's previous run, and the previous run's findings missing from this one |
| Base image, Dockerfile, Dependencies | package jobs: which image layer added the package: the base image's, an OS package from Precogly's Dockerfile, or a language package from its lockfile |
| table | sortable; CSV exports what is filtered. Package jobs list package and CVE; code jobs (`semgrep`, `trivy-config`) list rule, file and line, and message |
| a row | for a package, the advisory, CVSS with its vector and source, CWE and references; for code, the matched code linked to GitHub at the run's commit, CWE, OWASP and references |

A finding is the same across runs when its vulnerability and its package (the
purl without its version) match, so upgrading a package that keeps a CVE open
leaves one finding rather than one gone and one new. A code finding is the same
when its rule, file and matched code match, wherever the lines moved.

## The scans

| scan | looks at | in the store |
|---|---|---|
| `trivy-backend` | known vulnerabilities in the backend's container image | yes |
| `trivy-frontend` | known vulnerabilities in the frontend's container image | yes |
| `semgrep` | Precogly's source code | yes |
| `trivy-config` | misconfigurations in Precogly's Dockerfiles | yes |
| `zap-baseline` | the running site, without logging in | not yet |
| `schemathesis` | every API endpoint, and whether one organization can reach another's data | not yet |

Every report stays on the scanner box under `/var/lib/lab/runs/<run-id>/<job>/`.
A scan reaches the store once `lab` has a parser for its report.

## Adding a person

Add their address to the `lab-core-team` list in the Cloudflare dashboard (Zero
Trust, My Team, Lists). No apply is needed, and they log in with a PIN like
everyone else.

## Development

```text
terraform/   the network, the three boxes, Cloudflare Access and the tunnel
lab/         the lab CLI, the scan definitions and the cross-tenant fuzzer
app/         the findings app: a Node API and the React UI
docs/
  setup.md   building the lab from nothing
  design.md  how it is built, and why
  mvp.md     the current plan
```

| directory | check |
|---|---|
| `lab/` | `uv run ruff check . && uv run mypy src tests && uv run pytest` |
| `app/` | `npm run check && npm test` |
| `terraform/` | `terraform fmt -check`, then `envchain terraform-lab terraform plan` |

Store tests skip unless `FINDINGS_TEST_DB` names a Postgres with the store's
schema. Read every plan for `aws_instance.*` replacements: a push to Precogly's
`main` or an edit to a user-data template replaces a box
([`docs/setup.md`](docs/setup.md), step 2).

[66]: https://github.com/precogly/precogly/issues/66
