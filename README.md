# Precogly security lab

A private copy of [Precogly](https://github.com/precogly/precogly) on AWS that its
core team attacks on purpose. Scanners run against it from a box beside it, and
every finding lands in a store the team reads in a browser.

![The findings app on the backend image's latest run: 900 findings, 702 of them from packages Precogly's Dockerfile installs](docs/images/findings-app.png)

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

From the findings app: **Run** in the top bar lists the scans, all checked, and
Start queues a run of the checked ones on the scanner box. A pill beside Run then
shows how far it has got ("Running · 1 of 3"); clicking it opens a drawer with
each scan's state, what it stored and how long it took. The pill stays until the
result has been seen. The Requests tab lists every run asked for this way.

From a laptop, set up `ssh scanner` and install `lab`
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

One run goes at a time, from either place. A second `--remote` says whose run is
going and since when; a run asked for in the app waits until the box is free,
and a second Start while one waits is refused. A run started from a laptop is
not on the Requests tab.

## Reading the findings

The findings app opens on an Overview: one row per scan with its latest run's
counts by severity and what is new and gone since its previous run. A row opens
the scan. The tabs across the top group the scans by kind, under their
industry names: SCA (known-vulnerable packages in the built images), SAST (rules
matched in the source), IaC (misconfiguration in the files that build the
images) and DAST (attacks on the deployed site over HTTP). A tab's badge counts its critical and high findings, or,
when it has none, all of them in grey. Inside a tab, a chip per scan narrows to
it, and the picker beside its name lists earlier runs. The URL names the tab,
scan and run, so a link opens the same view. For a run it shows:

| part | what it shows |
|---|---|
| severity tiles | counts per severity, with info for ZAP; click one or more to filter |
| fix available | package scans: findings whose package has a fixed version |
| new and gone | findings missing from the scan's previous run, and the previous run's findings missing from this one |
| Base image, Dockerfile, Dependencies | package scans: which image layer added the package: the base image's, an OS package from Precogly's Dockerfile, or a language package from its lockfile |
| table | sortable, 50 rows a page (10 to 100 on offer); CSV exports every filtered row. Package scans list package and CVE; code scans (`semgrep`, `trivy-config`) list rule, file and line, and message; `zap-baseline` lists the alert and how many URLs raised it |
| a row | for a package, the advisory, CVSS with its vector and source, CWE and references; for code, the matched code linked to GitHub at the run's commit, CWE, OWASP and references; for an alert, ZAP's description and solution, the URLs, the evidence, CWE and references |

A finding is the same across runs when its vulnerability and its package (the
purl without its version) match, so upgrading a package that keeps a CVE open
leaves one finding rather than one gone and one new. A code finding is the same
when its rule, file and matched code match, wherever the lines moved. An alert is
the same when its ZAP alert ID (`alertRef`) matches.

## The scans

| scan | looks at | in the store |
|---|---|---|
| `trivy-backend` | known vulnerabilities in the backend's container image | yes |
| `trivy-frontend` | known vulnerabilities in the frontend's container image | yes |
| `semgrep` | Precogly's source code | yes |
| `trivy-config` | misconfigurations in Precogly's Dockerfiles | yes |
| `zap-baseline` | the running site, without logging in | yes |
| `schemathesis` | every API endpoint, and whether one organization can reach another's data | not yet |

Every report stays on the scanner box under `/var/lib/lab/runs/<run-id>/<job>/`
until the box is replaced; what was stored stays in the store. A scan reaches
the store once `lab` has a parser for its report.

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

Store tests skip unless `FINDINGS_TEST_DB` names a Postgres container with the
store's schema; `lab`'s also need `FINDINGS_TEST_DSN`, a URL for `lab_writer` on
it (`lab/tests/test_worker.py` has the setup). Read every plan for `aws_instance.*` replacements: a push to Precogly's
`main` or an edit to a user-data template replaces a box
([`docs/setup.md`](docs/setup.md), step 2).

[66]: https://github.com/precogly/precogly/issues/66
