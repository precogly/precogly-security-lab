# Precogly security lab

A private copy of [Precogly](https://github.com/precogly/precogly) on AWS that we
attack on purpose with scanners and a fuzzer.

It's for Precogly's maintainers. It isn't a way to host Precogly ([#66][66]).

## What's in it

Three machines in one AWS network:

| Machine | What runs on it | Who can reach it |
|---|---|---|
| **precogly** | Precogly at the latest commit on `main`, seeded with two organizations so cross-tenant access can be tested | People, through Cloudflare Access; scanners, directly inside the network |
| **scanner** | Every scan, each in its own container, started by the `lab` command | Maintainers, with `ssh scanner` |
| **findings** | The Cloudflare tunnel, and Postgres holding the findings | The scanner machine, to store findings |

None of them accepts a connection from the internet. People come in through a
Cloudflare tunnel, and `ssh` goes through AWS Session Manager.

## Using it

**Open Precogly.** Go to <https://precogly.benchshed.com>. Cloudflare emails you a
one-time code; after that, Precogly's own login page accepts `admin@precogly.dev` /
`admin123`. Cloudflare lets in only the addresses listed in `access_emails` in the
lab's Terraform settings.

**Run a scan.** Set up `ssh scanner` and install `lab` on your laptop
([`docs/setup.md`](docs/setup.md), sections 3 and 6), then:

```sh
lab jobs                          # list the scans
lab run --remote trivy-backend    # run one on the scanner machine and watch it
lab run --remote --all            # run every scan
```

```text
scanner box: lab at 6ecffe61c76e
run 20261206T054121Z-891a2d7, Precogly at 891a2d7
  ✓ trivy-backend    ok · report.json · 898 stored (0m28s)
```

The scan keeps running if you close your laptop; `lab run --remote --attach` picks
it up again.

## The scans

| Scan | What it looks at |
|---|---|
| `trivy-backend` | Known vulnerabilities in the backend's container image |
| `trivy-frontend` | Known vulnerabilities in the frontend's container image |
| `semgrep` | Precogly's source code |
| `zap-baseline` | The running site, without logging in |
| `schemathesis` | Every API endpoint, including whether one organization can read another's data |

Every report is kept on the scanner machine, under `/var/lib/lab/runs/`. A scan
whose job file names a `findings` parser also writes its findings to Postgres on
the findings machine.

## Repository

```text
terraform/   the network, the three machines and the Cloudflare setup
lab/         the `lab` command, the scan definitions and the cross-tenant fuzzer
docs/
  setup.md   building the lab from nothing
  design.md  why it's built the way it is
  mvp.md     the current plan
```

To build or rebuild the lab, follow [`docs/setup.md`](docs/setup.md).

[66]: https://github.com/precogly/precogly/issues/66
