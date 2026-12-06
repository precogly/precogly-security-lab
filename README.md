# precogly-security-lab

Precogly's security lab: a Precogly deployment for scanners and pentest agents to
attack.

It runs on AWS. People reach it in a browser through Cloudflare Access, with an
emailed one-time PIN; nothing on the internet reaches a box. It is not a hosting
offering ([#66][66]).

## How it works

```text
  you, teammates ── browser, PIN ──► Cloudflare Access ── tunnel ──► findings box
                                                                     (cloudflared)
                                                                         │
                                                                         ▼ :443
  scanner box ── VPC, private name ─────────────────────────────►  precogly   Precogly, as its
       │                                                           instance   AWS guide deploys it
       │  scanners and agents run here; `lab` runs each one and keeps
       │  its report in the run's directory on the box
  operator ── ssh scanner, over SSM Session Manager ──► any box
```

- **precogly** is Precogly at the latest commit of `main`, deployed with Precogly's
  own [AWS self-hosting guide][guide] and its seed data: two organizations, so
  cross-tenant access can be tested. Everyone uses one name,
  `precogly.benchshed.com`; scanners resolve it to the instance's private address
  and skip Cloudflare.
- **scanner** is where every scanner and AI pentest agent runs, on its own box so
  that untrusted code stays off teammates' laptops.
- **findings** runs `cloudflared`, so the tunnel's credential is not on the
  target. The findings app will run here too.

There is no findings record yet. SecObserve held the findings until 2026-12. Its
replacement, the lab's own store and findings app, is planned in
[`docs/mvp.md`](docs/mvp.md).

Every scan runs through one command, `lab`, so adding a scanner is one definition
file, not another script. See [`lab/README.md`](lab/README.md).

## Repository layout

```text
  terraform/   the network, the three boxes with their first-boot scripts, and
               the Cloudflare tunnel and Access application
  lab/         the `lab` CLI and the cross-tenant harness (Python, uv)
  docs/
    setup.md   standing the lab up: accounts, Terraform, SSH over SSM, checks
    design.md  why it is built this way: decisions, rejected alternatives, phases
    mvp.md     the next steps: the findings store and app
```

## Getting started

Follow [`docs/setup.md`](docs/setup.md): the Cloudflare token, `terraform apply`,
an `~/.ssh/config` entry, then the checks.

## Status

| | |
|---|---|
| Network, Precogly, scanner and findings boxes | built on Cloudflare Access and SSM; setup.md's checks not yet run since the move off Tailscale |
| `lab` CLI | `lab jobs`, `lab run`, `--dry-run`; reports kept on the scanner box |
| Jobs | `semgrep`, `trivy-*`, `zap-baseline`, `schemathesis` |
| `lab run --remote` (run from a laptop, follow) | built; checked end to end over Tailscale SSH, not yet over SSM |
| `lab run --check` | designed, not built |
| Findings store and app | planned, [`docs/mvp.md`](docs/mvp.md) steps 2 and 3 |
| Cross-tenant harness | stack and fuzzing checked; authorization oracle and milestone probes still under review |
| Fargate scan jobs, orchestration | later phases, not started |

First milestone, parked until the harness's findings reach the store: the harness
finds [#226][226], [#227][227] or [#405][405], open Precogly authorization bugs.

## Design

Read [`docs/design.md`](docs/design.md) before adding anything. Two anti-goals:

- **Build the findings store only as far as it teaches.** This reverses the
  original anti-goal (D18). Detection results have nowhere upstream to live, and
  the finding lifecycle is vulnerability-management work the lab sets out to learn.
- **Do not let the AI layer become the project.** An autonomous pentest agent is one
  more sandboxed job; the isolation around it is the work.

[66]: https://github.com/precogly/precogly/issues/66
[226]: https://github.com/precogly/precogly/issues/226
[227]: https://github.com/precogly/precogly/issues/227
[405]: https://github.com/precogly/precogly/issues/405
[guide]: https://github.com/precogly/precogly/blob/ac22b875c5542a9be1db73f53373f0fa5eac22cc/docs/guides/self-hosting-aws.md
