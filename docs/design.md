# Security orchestration platform

A lab on AWS for running Precogly deployments for different purposes. One
deployment is a target for security scanners and pentest agents. Another is where
the core team tries out a feature that needs real infrastructure, such as Entra ID
SSO ([#585](https://github.com/precogly/precogly/issues/585)). People reach the lab
in a browser through Cloudflare Access, the operator's shell goes over SSM, and
scanners reach the instance over the VPC. Nothing in AWS accepts a connection from
the internet.

Phase A is three boxes: a Precogly instance, a scanner box where scanners and AI
pentest agents run against it, and a findings box holding the tunnel, the lab's
findings store and the findings app. `lab`, a CLI, runs every scanner as a job
under one contract and writes each job's findings to the store. Off-the-shelf
scanners and a hand-written pentest harness are equal citizens: each is a job.

Designs the lab has left behind (DefectDojo, SecObserve, Tailscale, Fargate for the
target) are listed under [Rejected](#rejected). A new decision edits the section it
belongs to.

## Goals

In priority order, because two of them pull against each other.

1. **Learn AWS by building a real multi-service system on it.** Primary. Measured
   by which services get used for a reason, and whether the networking, IAM and
   orchestration are built and debugged rather than copied. The gap this closes:
   load-balancer classes, VPCs, security groups, and routing between services.
2. **Produce an application-security capability and the evidence for it.** The
   lab runs real tools against a real target and finds real defects. It is also
   the substrate for the AppSec pipeline's Phase 3 and Phase 5 work
   (`precogly/docs/design/appsec-pipeline-plan.md`, gitignored scratch in the
   Precogly working tree), which had no runner. Vulnerability management (dedup,
   suppression with a recorded reason, the new/updated/resolved lifecycle) is part
   of this goal: the lab is where that work gets done and explained.
3. **Give the core team a lab.** Two or three people need a shared place to run
   Precogly the way users run it, in whatever configuration a piece of work needs,
   without hand-building a server each time.
4. **A resume artifact that survives scrutiny.** It can be defended cold: design
   owned, debuggable unaided. See [Resume evidence](#resume-evidence).

The anti-goal: the AI layer must not become the project. Autonomous LLM pentest
agents are the least mature thing here. They are a hardened job type the lab can
run, not its purpose. Debugging prompt loops is not learning AWS.

Until 2026-12-05 a second anti-goal forbade building a findings store, on the
grounds that one is solved upstream. It was reversed: detection results (attack
cases against rules) have no home in any off-the-shelf store, and the core team
needs one app for results and runs. The guard it stood for remains in
[The findings store](#the-findings-store): nothing is built there until a job needs
it.

## Where this sits relative to Precogly

The code lives outside Precogly's repository, in `precogly-security-lab`. Hosting
Precogly as a product is scoped out by
[#66](https://github.com/precogly/precogly/issues/66) ("not yet needed"), and this
lab does not change that: nothing here is a service Precogly offers its users.

The project uses the lab without owning it. Whoever deploys the lab owns it: it
runs in their AWS account, and they decide who reaches it.

Every instance deploys Precogly by following
[`docs/guides/self-hosting-aws.md`](https://github.com/precogly/precogly/blob/ac22b875c5542a9be1db73f53373f0fa5eac22cc/docs/guides/self-hosting-aws.md),
Precogly's own guide to self-hosting on AWS ([The instance](#the-instance)). The
harness exercises Precogly's multi-tenant and BYOM surfaces on those instances.

## Requirements

Every section below should trace back to a row here; one that does not is a patch.

| | Requirement | Comes from |
|---|---|---|
| R1 | The core team reaches the lab over HTTPS, behind an identity check. Nobody else reaches it | Goal 3 |
| R2 | An instance runs Precogly the way users run it, so behaviour seen in the lab is behaviour users would see | Feature testing (goal 3), and findings that apply to real installs (goal 2) |
| R3 | Instances differ by a small config, not by hand-built servers: the git ref (`main` for now), auth mode (local or Entra ID), seed data, extras | One lab, many purposes (goal 3) |
| R4 | Scanners and agents reach the instance they target, and no other instance | Scanning (goal 2); a team member's instance is not a target |
| R5 | An instance can be reset, and one that is forgotten is eventually removed | Pentest damage, and cost |
| R6 | An agent that escapes its job reaches nothing beyond its target: not other instances, not the base, not the internet | The agent sandbox (Phase E). Not met in Phase A: the scanner box has internet egress |

Not required for now: a Claude.ai MCP connector reaching an instance. It would need
Anthropic's servers to pass R1's identity check.

## Architecture

Phase A is three EC2 instances in one public subnet. Each kind of user reaches the
lab by its own path ([Access](#access)). Security groups allow the box-to-box paths
and nothing from the internet.

```text
  operator ── ssh <box> ── SSM Session Manager ──► any box, no inbound port

  core team's browser ── emailed PIN ──► Cloudflare Access
          ┌─────────────────────────────────┘
          │ tunnel, dialled out by cloudflared
  ┌─ VPC, ┼ public subnet ─────────────────────────────────────────────────┐
  │       ▼                                                                │
  │   findings box  ─── :443 ───►  instance                                │
  │   cloudflared                  https://precogly.benchshed.com          │
  │   findings app                 EC2: compose, Caddy (tls internal),     │
  │   Postgres: findings store     Django, nginx, Postgres                 │
  │       ▲                             ▲                                  │
  │       │ :5432                       │ :443, private zone answers       │
  │   scanner box ──────────────────────┘ the instance's private address   │
  │   scanners, harness, AI agents, `lab`                                  │
  │                                                                        │
  │   security groups: the three arrows above are the only inbound rules   │
  └────────────────────────────────────────────────────────────────────────┘
          ▲
          └── the internet: no path in. Every box has a public IP only so
              packages, images, SSM and the tunnel can go out without a NAT.
```

### Scanners meet Precogly's own TLS and headers

A scan has to measure the thing being assessed. The AppSec plan withdrew ZAP's
Reason A because it scanned through a proxy whose security headers came from
somewhere else. Scanners reach the instance's own Caddy over the VPC. People go
through the tunnel and see Cloudflare's TLS and any headers its edge adds, which is
why no scanner uses that path.

### What a scan measures

- *Application layer*: cross-tenant authorization, injection, mass assignment,
  malformed-input 500s, dependency CVEs. These live in the Django code and are the
  same whatever the network position. They run against a lab instance.
- *Deployment layer*: TLS configuration, response headers, exposed ports, what the
  app can reach from where it sits. An instance follows Precogly's deployment
  guide, so the parts that come from Caddy, compose and Django settings are
  measured as users would have them. The internet exposure is not: the guide opens
  22, 80 and 443 to the world, and the lab does not (R1). Findings about that
  exposure come from reading the guide, not from scanning.

## AWS services, and the learning each one carries

A service is here only if building with it teaches one of the skills goal 1 lists:
load-balancer classes, VPCs, security groups, routing between services.

| Service | Role in the lab | What it teaches |
|---|---|---|
| VPC, one public subnet | Phase A's network: all three boxes. Private subnets and a NAT come back with Phase B's jobs | Subnet as a routing fact, not a label |
| Route tables, IGW | The boxes reach packages, images, SSM and Cloudflare through the internet gateway, with no NAT | The public/private split *is* the route table, and a public subnet with no inbound rule is still closed |
| Security groups | One per box, egress written out. Inbound rules are the box-to-box paths only: scanner and findings box to the instance on 443, scanner to the store on 5432 | A group as a label and as a rule's source, default-deny ingress, and what a group cannot express (identity) |
| Route 53 private hosted zone | Answers the instance's public name with its private address inside the VPC, so scanners skip the tunnel | Split-horizon DNS, and the VPC settings it depends on (DNS hostnames) |
| SSM Session Manager, Run Command, IAM Identity Center | The operator's shell on every box as an SSH `ProxyCommand`, and the findings app's deploys, under an Identity Center user rather than root keys | Access without an inbound port; human identity in AWS separate from the account |
| EC2, EBS | The instance, the scanner box, the findings box; the store's data on its own volume | User data, instance profiles, IMDSv2, what a box needs to come up unattended, and data that outlives its box |
| Secrets Manager | The tunnel token, `lab_writer`'s connection to the store, the scanner box's SSH host keys; later, model keys for the AI jobs | Secret handling without baking into images or user data |
| SSM Parameter Store | The Precogly commit, written by Terraform only ([The instance](#the-instance)) | A value one side writes and the other may only read |
| Terraform modules and per-instance state | Phase B: the instance stack, called once per instance | Base/instance layering, state isolation, safe create and destroy |
| ECS / Fargate, S3 | Phase B: every scan job, and its raw output | Task definitions and networking, prefix-scoped access |
| Step Functions, EventBridge, SQS | Phase B: fan out, wait, collect; schedules; backpressure | Orchestration, Map state, retry and catch, queues |
| IAM task roles | Phase B: each job gets only what it needs | Least privilege as a control, an AppSec lesson delivered as an AWS one |

No phase teaches the ALB or RDS. A target deployed the way Precogly documents has
neither, and SecObserve, which was to run on them, was deleted. That is the cost of
R2.

Terraform rather than CDK: it makes the resource dependency graph explicit, which
is how what-depends-on-what in a VPC is learned, and the `.tf` corpus feeds
Precogly's Terraform-to-DFD work
([#294](https://github.com/precogly/precogly/issues/294)), which had none.

## Access

Each kind of user reaches the lab by its own path, chosen from what that user does
there.

| Who | Needs | Path |
|---|---|---|
| The core team | Read findings, start a run, use the target's UI | Browser, emailed one-time PIN, Cloudflare Access |
| The operator | A shell on any box, from a terminal | `ssh <box>` over SSM Session Manager |
| Scanners | The instance's Caddy on 443 | The VPC, allowed by a security group |

```text
  core team ── browser, emailed PIN ──► Cloudflare Access
                                          │ tunnel: outbound from the lab, no inbound port
                                          ▼
                                   cloudflared on the findings box
                                     ├──► findings app            findings.benchshed.com
                                     └──► instance's Caddy :443   precogly.benchshed.com
  operator ── ssh <box> ── SSM Session Manager ──► any box, no inbound port
  scanner box ── VPC private address, security group ──► instance's Caddy :443
```

The Terraform is in `terraform/cloudflare.tf`, `private_dns.tf` and `findings.tf`.

1. **Why Cloudflare Access.** Nobody installs anything or joins a network. A person
   types a short name on the lab's domain, `benchshed.com`, and proves their address
   with an emailed one-time PIN. The policy is the authorization check: the PIN
   proves who someone is, and the policy decides whether that address is let in.
2. **Why the PIN, not GitHub login.** Cloudflare enables the PIN by default, so
   there is no OAuth app and no client secret to store and rotate. A login is as
   strong as the person's mailbox. GitHub login would let the policy say "member of
   a GitHub team", but the `precogly` organization has no core-team team.
3. **Who is let in** is the Zero Trust email list `lab-core-team`, edited in the
   dashboard. Terraform finds it by name and the policy includes it, so adding a
   person needs no apply, and only whoever edits the list needs the dashboard.
   The token reads lists through its Zero Trust Read permission, which also lets
   it read Gateway policies. Rejected: the addresses in a Terraform variable,
   which made adding a person an apply.
4. **Every hostname gets its own Access application, never a wildcard.** The domain
   is shared with personal projects outside the lab. Cloudflare documents how a
   wildcard ranks against a specific hostname only for private hostnames, not
   public ones. Each project has its own tunnel; the lab's tunnel credential routes
   only to the lab.
5. **Why SSM for shells.** Only the operator needs one. `aws ssm start-session` as
   an SSH `ProxyCommand` makes `ssh scanner` work from a terminal through IAM the lab
   already uses, with no port 22 and no key pair to hand out.
6. **Why cloudflared runs on the findings box.** A compromised instance then holds
   no tunnel credential. No box's security group admits a connection from the
   instance either.
7. **One name for the instance, answered two ways.** Publicly,
   `precogly.benchshed.com` is the tunnel. Inside the VPC a Route 53 private zone for
   that hostname alone answers with the instance's private address, so scanners
   reach Caddy directly. Two names were the alternative, listed twice in
   `ALLOWED_HOSTS` and Caddy. A scanner run anywhere but the VPC would scan
   Cloudflare instead, so `lab` refuses a public answer.
8. **The certificate scanners see is from Caddy's `tls internal`,** with its root
   installed nowhere. Each job that speaks TLS turns verification off in its own
   definition, and `cloudflared` does the same toward Caddy. The chain is the one
   thing no scanner measures; protocols, ciphers and headers are the guide's. ZAP
   2.17.0 needed no change: its `SSLConnector` trusts any server certificate by
   default (`relaxedTrust = true`). Rejected: Caddy's root installed on the scanner
   box and in every scanner image, which every image rebuild would have to repeat;
   and DNS-01 through Cloudflare, which puts a DNS token on the instance, the box
   most likely to be compromised.
9. **Apps behind Access check its JWT.** The findings app verifies
   `Cf-Access-Jwt-Assertion` on every request rather than trusting the header is
   present ([The findings app](#the-findings-app)). Precogly's `/mcp` and OAuth
   endpoints sit behind Access with the rest; no MCP client uses the lab.

Rejected for people's access:

- **Tailscale on each box** (built 2026-10-17, removed 2026-12-05). Every person
  installed a client and took a tailnet seat, names were long
  (`<name>.<tailnet>.ts.net`), and a node key sat on the target.
- **Pomerium, self-hosted.** People would see the lab's own TLS, but it costs a
  public port and a proxy to run. Revisit if what people see over TLS has to be
  what the guide serves.
- **An ALB with OIDC authentication.** GitHub is not an OIDC provider, so it needs a
  broker such as Cognito, and the ALB is about $16/month or more.
- **AWS Verified Access.** $0.27 per application-hour at launch pricing, about
  $197/month per application.
- **SSM port-forwarding for everyone.** Every person would run a CLI session, map a
  hostname to localhost, and need an IAM identity.
- **A security-group allow list of home addresses.** An address is not an identity:
  anyone sharing a teammate's network passes.

What it costs:

- People see Cloudflare's TLS and any headers its edge adds; scanners see Caddy's.
  A TLS or header issue a core-team member reports from the browser must be
  reproduced against Caddy over the VPC before it counts. Caching is off for these
  names.
- Cloudflare sees people's lab traffic in plaintext, the seed logins included.
- The names resolve publicly, to Cloudflare's edge. Access decides who gets past the
  login page, not who can learn that a name exists. Names carry nothing sensitive.
- A domain to renew, and a $0.50/month private zone.
- The tunnel token goes through Terraform state into Secrets Manager. Anyone with
  the Cloudflare API token can fetch it again, so keeping it out of state would
  protect nothing.

## The instance

An instance is Precogly deployed the way
[its AWS guide](https://github.com/precogly/precogly/blob/ac22b875c5542a9be1db73f53373f0fa5eac22cc/docs/guides/self-hosting-aws.md)
deploys it: one EC2 running compose, with Caddy, Django and gunicorn, nginx serving
the SPA, and Postgres, seeded with two tenants. The lab departs from the guide only
where R1 forces it, and each departure is marked `Departure:` with its reason in
`terraform/precogly-user-data.sh.tftpl`:

- **Ingress.** The guide opens 22, 80 and 443 to the world. The lab's security group
  has no inbound rule but 443 from the scanner and findings boxes.
- **Certificates.** `tls internal` instead of ACME HTTP-01, which needs port 80 open
  to the internet ([Access](#access), item 8). The guide's `dns: 8.8.8.8` lines go:
  they served only ACME lookups, and they would bypass the VPC resolver, the only
  one that answers the lab's private name.
- **Hostname.** `ALLOWED_HOSTS`, `CORS_ALLOWED_ORIGINS`, `FRONTEND_URL` and the MCP
  URLs carry `precogly.benchshed.com`, and `ALLOWED_HOSTS` has no IP address.
- **Shell.** SSM rather than SSH with a key pair.

The seeded `admin@precogly.dev` / `admin123` account stays: everyone who can reach
the instance is meant to, and authenticated scans need a known login.

### Which commit it runs

At plan time Terraform's `http` data source resolves `precogly_branch` (`main`) to a
SHA through `GET /repos/precogly/precogly/commits/<branch>` with `Accept:
application/vnd.github.sha`, which returns the bare SHA (unauthenticated, 60
requests an hour). The instance deploys that SHA, and Terraform writes it to an SSM
parameter the scanner box reads, so both always mean the same commit. No role on
either box has `ssm:PutParameter`: if the instance published its own commit, a
compromised target could choose what the harness builds. Rejected: a pinned SHA in
`terraform.tfvars`, bumped by hand, which lags `main` until the operator bumps it.

### Later: a base and instances by name

Phase A writes its one instance out literally. Phase B makes an instance one call of
a Terraform module, with its own state keyed by the instance's name, its differences
a small config (R3). A long-lived base holds everything else. Security labs with
many configurations are built this way: GOAD (labs × providers × extensions), Ludus
(a range config of VM templates plus roles), Splunk Attack Range
(`config/<attack_range_id>.yml` per range), CloudGoat (one folder per scenario), and
per-pull-request preview environments.

- Rejected: one shared deployment the team and the scanners take turns on. A pentest
  agent's damage lands in a teammate's test, and one deployment holds one
  configuration.
- Rejected: a Terraform root per purpose (`sso/`, `pentest/`). The combinations
  written out by hand; the copies drift.
- Rejected: Terraform workspaces. Which instance a command acts on is set by
  `terraform workspace select`, easy to get wrong when destroying. State by name
  keeps the instance in the command.

What it costs:

- Any apply after a push to Precogly's `main` replaces the instance and loses its
  database, even an apply made to change something else. Read the plan for
  `aws_instance.precogly` before every apply.
- Plans need GitHub's API to answer. Offline, or over the unauthenticated limit, a
  plan fails rather than deploying a guess.
- A finding cannot be reproduced on an old commit without a pin. Add an optional
  override when that is first needed.
- Instances need a reaper once there are several, or they accumulate (R5).

## The scanner box and `lab`

The scanner box is an EC2 in the same subnet with no inbound rules. Scanners, the
harness and AI agents run there, each as a container. `lab` runs every one of them
under one contract, so N tools and M targets are N + M definitions, never N × M
scripts.

- Rejected: team laptops. An autonomous agent runs commands its model chooses, and
  on a laptop it does so with that person's files, credentials and home network.
- Rejected: scanners on the instance. They would measure from localhost, and their
  damage would mix with the target's state.
- Rejected: Fargate jobs in Phase A. The eventual answer (Phase B), but before the
  first finding it adds task definitions, networking and an S3 handoff.

### The job contract

A job is a TOML file in `lab/src/lab/jobs/`, inside the package so that
`uv tool install` ships it, read with `tomllib` into a frozen dataclass that rejects
unknown keys. Data, not code: a job that needs logic ships it in its image or its
assets.

```toml
# lab/src/lab/jobs/trivy-backend.toml
name        = "trivy-backend"
title       = "Backend image"                     # what the app calls it
section     = "image"                             # image, code or app
image       = "aquasec/trivy:0.76.0"              # a tag, never `latest`
inputs      = ["precogly-images"]                 # mounted read-only under /in
scans_image = "precogly-backend"
command     = ["image", "--input", "/in/precogly-images/backend.tar",
               "--scanners", "vuln", "--format", "json",
               "--output", "/out/report.json"]
report      = "report.json"                       # relative to /out
timeout     = "30m"
findings    = "trivy"                             # lab parses it into the store
```

What `lab` gives every job container:

| | |
|---|---|
| `/out` | the job's run directory, writable; the report goes here. A job can move it with `out_mount`: `zap-baseline.py` writes reports only under `/zap/wrk` and exits 3 if that is not mounted (lines 302–309 at v2.17.0) |
| `/run/lab/target.json` | the target's URL and logins, read-only |
| `/in/<input>` | each input the job declares, read-only |
| env | `TARGET_URL`, `PRECOGLY_SHA`, `RUN_ID`, `OUT_DIR=/out` |
| secrets | each name in `secrets`, as an env var: `anthropic-api-key` becomes `ANTHROPIC_API_KEY` |
| command placeholders | `{target_url}`, `{precogly_sha}`, `{run_id}`; any other `{name}` is an error at load |
| network | Docker's bridge network, with the target's host pinned to its private address |
| working directory | the image's own, unless the job sets `workdir` |

1. **Inputs are what a job needs built from Precogly at the run's commit,** prepared
   once per run and cached by SHA:
   - `precogly-source`: the checkout, for SAST (Semgrep).
   - `precogly-images`: the backend and frontend images as `backend.tar` and
     `frontend.tar`, for `trivy image --input`.
   - `precogly-stack`: a throwaway Precogly of the job's own on a network with no way
     out ([The cross-tenant harness](#the-cross-tenant-harness)). `{target_url}` is
     then that stack, and it is deleted when the job ends.
   - `semgrep-rules`: Semgrep's rules, pinned
     ([Semgrep's rules](#semgreps-rules)). Not built from Precogly, so it is cached
     by the rules' commit instead of Precogly's.
2. **`secrets`** names entries under `precogly-seclab/jobs/` in Secrets Manager.
   `docker run` gets `--env NAME` with no value and reads it from `lab`'s
   environment, so no secret reaches the command line, `ps`, `--dry-run` output, the
   run directory or `meta.json`. Handing a key to untrusted code is inherent to
   running an agent; the key should be scoped to the lab, with a spending limit.
3. **Bridge network, never host.** Checked on the scanner box 2026-10-17: a bridge
   container reached the target and could not get a metadata token. With host
   networking it could, and the box's role reads the store's credential.
4. **Success is "the report exists and is not empty", not the exit code.** Many
   scanners exit non-zero when they find something: `zap-baseline.py` at v2.17.0
   exits 1 for a FAIL, 2 for warnings only, 3 for any other failure. The exit code
   is recorded in `meta.json`.
5. **A failed job stores nothing.** A truncated report would look like every finding
   it lacks had been fixed.
6. **`timeout`**, `"45m"` style, default `1h`, at most `12h` (both arbitrary). On
   timeout `lab` kills the container by name and the job fails.
7. **The report's format is the tool's own**, chosen for what the finding is about:
   - Images (Trivy): Trivy's JSON. SARIF cannot say which package in an image a
     finding is in: every result points at the image. CycloneDX lists every source's
     rating but drops the severity Trivy chose: taking a vulnerability's first rating
     gave a different severity from Trivy's on 230 of 898 pairs (2026-12-06).
   - Code (Semgrep, the harness): SARIF, read by `lab.tools.sarif` without a library.
     The SARIF packages on PyPI (2026-12-06) are a 2019 object model with no
     loader, a CLI that depends on matplotlib, or 0.x pydantic bindings with no
     named maintainer, and none of them maps Semgrep's tags and levels, which is
     most of the parser.
   - Trivy's misconfiguration checks: Trivy's JSON, as for images. Its SARIF
     holds the same findings, which would let `lab.tools.sarif` read them, but
     loses what the app shows. On Precogly `27d8ae2` with Trivy 0.76.0 both
     formats gave the same 4 failures (2026-12-06), and the SARIF:
     1. puts the severity only in a rule tag (`HIGH`); its level `error` covers
        critical and high alike;
     2. writes `1:1` for a check on the whole file, where the JSON writes no
        line, so the app would show "line 1";
     3. folds the message into one text blob with the artifact, severity and
        link;
     4. drops the lines that caused the failure and all references but one.
     Reading it would still take Trivy-specific code for the first two.
   - ZAP: its traditional JSON report.
8. **A job names its parser** (`findings = "trivy"`). A job without one keeps its
   report in the run's directory until one is written.
9. **One function builds every container**, `lab.container.run_args`, rather than a
   job class per tool, whose overrides would be the per-tool scripting this contract
   removes. Every planned tool fits image + command + report. A `Runner` protocol
   arrives with its second implementation (Fargate), not before.
10. **A finding must have the same identity in every run.** Run-to-run comparison
    matches findings, so a job whose titles or locations vary between runs (a
    timestamp, a seed's object ID) reports every finding as gone and new again. `lab`
    rewrites container paths (`/in/precogly-source/...`) to repository paths, and the
    harness keys findings by route and method, never by object ID.

A target is a TOML file too, `lab/src/lab/targets/pentest.toml`: URL and the seed's
logins, which are published constants, not secrets.

### Semgrep's rules

The Semgrep job runs `p/default`'s rules from
[semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) at a pinned
commit, not the registry's `p/default`, which changes without a version and so can
move the counts with no change to Precogly.

1. **What is pinned.** `lab/src/lab/tools/semgrep-rules.toml` names the commit and the rule
   files `p/default` used when it was last refreshed: 1,005 files at `8eb1ac1`
   (2026-12-05). The registry served 1,073 rules on 2026-12-06; 1,041 of them are in
   those files. Seven match only with case ignored, because the registry lowercases
   their ids (`X509-subject-name-validation` in the file); a local run names them as
   the file spells them.
2. **Why not copy the rules into this repository.** The Semgrep Rules License v1.0
   allows use "only for your own internal business purposes" and "does not allow you
   to distribute the rules". This repository is public. The box clones the rules;
   the repository holds only their paths.
3. **What is left out.** 32 of `p/default`'s rules are not in semgrep-rules: 18 from
   [trailofbits/semgrep-rules](https://github.com/trailofbits/semgrep-rules)
   (AGPL-3.0; 11 for Go, 7 for Python, such as pickle loading and tarfile path
   traversal) and 14 for Solidity. None of them fired on Precogly `27d8ae2`.
4. **The layout keeps the registry's rule ids.** Semgrep names a local rule by its
   directory, relative to the working directory, then its id; the registry also puts
   the file's name between them (`logging.logger-credential-leak.python-logger-credential-disclosure`).
   The input puts each file in a directory named after it, and the job runs from the
   input's root (`workdir`). Run that way on Precogly `27d8ae2`, the pinned rules gave
   the same 32 findings as `p/default`, with the same rule ids, files, lines and
   messages (2026-12-06). Rule ids are part of a code finding's key, so a change in
   them would show every finding as gone and new again.
5. **Each finding links the rule's file at the pinned commit.** The registry's SARIF
   carries a `helpUri` to the rule's page on semgrep.dev; a local run carries none.
   That page shows the rule as the registry has it today, which may not be the rule
   that ran.
6. **Refreshing** is `lab/scripts/refresh_semgrep_rules.py`: it fetches `p/default`,
   clones semgrep-rules at its head, rewrites the TOML, and lists the rules it could
   not place. A refresh is a commit, so its effect on the counts shows as one run
   against the one before.

A run ID is `<UTC timestamp>-<first 7 of the SHA>`, such as
`20261206T164553Z-27d8ae2`, to the second so two runs in one minute do not collide.
Run directories are `/var/lib/lab/runs/<run-id>/<job>/` on the scanner box.

### The CLI

```text
lab jobs                       list job definitions, and fail on any that do not load
lab run <job>... [--all]       run jobs against the target, storing each parsed report
lab run <job> --dry-run        read the real address and commit; print every change a
                               run would make; make none
lab run ... --remote           run on the scanner box from a laptop, and follow it
lab run --remote --attach      follow the run in progress on the scanner box
lab run --remote --stop        stop that run, clean up, report any leftovers
```

- **One run path.** Jobs run only through `lab`, only on the scanner box. A laptop
  run is a test of the job, not a run.
- **Every side effect goes through one runner,** tagged as a read or a write, so
  `--dry-run` prints every change and tests script every effect in one place.
- **The CLI is Typer.** Options are typed parameters, so mypy checks them; rich, which
  draws progress, comes with it. Typer is 0.x, so `uv.lock` pins it and an upgrade is
  deliberate. Rejected: Click, whose decorators are matched to parameters by name,
  unchecked.
- **Install:** the scanner box installs `lab` from this repository at a commit, with
  `uv tool install`.

### Remote runs

`lab run --remote` runs on the scanner box from the operator's laptop.

1. **The box decides what runs.** It runs its own `lab`, at the commit it was
   installed at, with that commit's job definitions; the laptop sends job names only.
   HCP Terraform does the same with a workspace's Terraform version. Rejected: the
   laptop installing its own `lab` on the box for each run. The box would run
   whatever is on the laptop, unpushed code included, beside untrusted jobs.
2. **The run is the transient system unit `lab-run`,** started with `sudo
   systemd-run --uid ubuntu`, so a dropped connection does not stop it and no
   lingering user session is needed. The run appends one JSON line per change of
   state to `/var/lib/lab/events/<nonce>.jsonl`; the laptop follows that file and
   draws it, so attaching again replays the run from its start. The nonce is in the
   unit's description, which is how `--attach` finds the file. `tail -F --pid` on the
   unit's main PID ends the stream when `lab` exits, so a run that dies without a last
   event is reported with its journal. Rejected: polling `meta.json`, which shows a
   job only once it ends.
3. **One run at a time.** The unit name is the lock: systemd refuses a second unit of
   the same name, and `--collect` stops a failed run holding it. A second
   `lab run --remote` reports the run in progress, who started it, when and at which
   commit.
4. **A stop cleans up and stores nothing.** `--stop` runs `systemctl stop lab-run`.
   The unit has `KillMode=mixed`, so SIGTERM reaches `lab` alone rather than every
   process at once. `lab` turns it into an exception: the running job's container is
   killed, its stack taken down, its `meta.json` written as `stopped`, and later jobs
   do not run. `--stop` then lists any `lab-` container, network or volume left.
   Checked on a `schemathesis` run with its stack up (2026-10-18): stopped and clean
   in 12 s.
5. **The event stream has its own version.** The first event is
   `{"type": "version", "lab": "<commit>", "events": 2}`, following Terraform's
   machine-readable UI. The laptop refuses an `events` version it does not know and
   names the commit to install; it ignores fields it does not know.
6. **Progress is per job, never a percentage.** No scanner reports progress without a
   terminal, checked in their source at the pinned versions. The laptop shows jobs
   finished, and for each job a spinner, its elapsed time and its result.

What it costs:

- R6 is not met. The box has internet egress, which an agent needs for its model
  API, and nothing stops it reaching any other host.
- The box holds `lab_writer`'s password beside untrusted code. `lab_writer` can only
  insert ([The findings store](#the-findings-store)). Phase B moves the write to a
  collector.
- Run artifacts live on the box's disk and go when it is replaced. Raw reports move
  to S3 in Phase B.
- Counts move for reasons other than the code: a new tool version, a changed rule
  pack, a new vulnerability database.
- Job containers write their run directory as whatever user the image runs as.
  ZAP's `zap` is uid 1000, the same as `ubuntu`; an image with another non-root uid
  cannot write its report.

## The cross-tenant harness

The harness is one job, `schemathesis`. It fuzzes the whole API of a throwaway
Precogly, built for the job at the instance's commit, and a check of the lab's own
replays every read of one tenant's object as the other tenant. Its milestone is
finding [#226](https://github.com/precogly/precogly/issues/226),
[#227](https://github.com/precogly/precogly/issues/227) or
[#405](https://github.com/precogly/precogly/issues/405) through `lab`. It is parked
until Schemathesis's SARIF goes to the store; the acceptance work is in
`SESSION.md`.

```text
  scanner box, the schemathesis job:
     1. read the SHA from SSM; build Precogly's backend image at it (cached per SHA)
     2. docker compose -p lab-<run>-schemathesis up, on a network with no way out:
          db       postgres:16, empty
          seed     the backend image: migrate, seed; exits
          backend  the backend image, the instance's settings
     3. schemathesis ──► http://backend:8000, logged in as admin@ (Demo Organization)
          fuzzes every operation the schema lists, writes included
          CrossTenant: each of admin@'s successful reads, lists and writes,
                       re-sent as contoso@ (Contoso Financial), must not
                       reach a Demo object
     4. failures, and object reads never probed ──► SARIF
     5. docker compose down -v, whatever happened
```

1. **Why Schemathesis, not a route walk of our own.** Measured at `94dd831`
   (2026-10-18): of 112 `api/` routes that take an object identifier, the schema
   served at `/api/schema/` lists 111. The one it lacks is
   `/api/auth/registration/account-confirm-email/{key}/`, a confirmation key and no
   tenant's object. Schemathesis also fuzzes, which a replayer would not.
2. **The check is the lab's, on Schemathesis's public API.** `CrossTenant` re-sends
   `admin@`'s successful requests with `contoso@`'s token through
   `case.call(headers=...)`:

   | probe | re-sent as `contoso@` | fails when | milestone bug |
   |---|---|---|---|
   | read | each 2xx `GET` of one object | anything but 403 or 404 | #227's leak |
   | list | each 2xx `GET` of a collection | a Demo-owned ID is in it | #405 |
   | write | each 2xx write naming a Demo-owned ID, in the path or the body | a 2xx | #226, #227's writes |

   An ID is Demo-owned when `admin@` created it in this run, or when `contoso@`'s read
   of it was refused. A shipped framework every tenant may see is never Demo-owned.
   Rejected: Schemathesis's own `object_level_authorization`. It replays reads only,
   so #226 is out of reach, and passes a peer that can list the object.
3. **A read never probed is a finding, not a pass.** Each object `GET` that never
   answered `admin@` with a 2xx becomes a low-severity finding named by its route.
4. **Full fuzzing writes, so the job gets a Precogly no one else uses.** The stack is
   new for each job and deleted after it. Rejected: fuzzing the instance, whose
   database every job and person shares. Rejected: a second instance on the
   instance's box, reset by an SSM document the scanner may send, which gives a box
   running untrusted code a lever on the target. Rejected for now: a seeded template
   database cloned per job (`CREATE DATABASE ... TEMPLATE`); revisit if seeding proves
   slow.
5. **The stack copies the instance's settings,** `workshop.py` included, so
   Schemathesis sends `X-Forwarded-Proto` as Caddy does, or production settings
   redirect every request to HTTPS. `ALLOWED_HOSTS` is the service name, `backend`.
6. **The network has no way out,** so a fuzzed backend with a request-forgery bug
   reaches only its database. Precogly's AI features fail there, which a fuzz run
   does not need.
7. **`/api/auth/` is not fuzzed.** Fuzzing logout and password changes as `admin@`
   could lock the run out of the account it tests with. Access tokens last 60
   minutes (`SIMPLE_JWT`), so the run logs in again when one expires.
8. **Shaped for Phase B.** Each Compose service is one container of a future Fargate
   task. ECS's `dependsOn` has `HEALTHY` and `SUCCESS` for Compose's conditions, and
   addresses are configuration, since Compose names services and Fargate uses
   `localhost`.

What it costs:

- It tests the code and its settings, not the deployment. Caddy, TLS and the
  frontend are not in the stack.
- A route the schema leaves out is not tested; one in 112 at `94dd831`.
- The settings are a copy, changed by hand when the instance's change.
- The scanner box builds Precogly's backend image: minutes on the first run of each
  SHA, cached after that.
- The oracle is not ready (2026-10-18 run at `94dd831`): it does not learn integer
  or foreign-key IDs, conflates resource types, and treats an unknown peer 2xx as a
  violation. The plan for it is in `SESSION.md`.

## The findings store

Postgres 18.7 in a container on the findings box, its data on a separate EBS volume
so that replacing the box, which any edit to its user data does, keeps the findings.
The schema is `terraform/findings-schema.sql`, applied at every boot; every change
to it is additive and idempotent, so a boot migrates the existing data in place.

```text
  scanner box: lab ── psycopg COPY ... FROM STDIN, as lab_writer ──┐
                                                                    ▼
  findings box:  findings-db  ── scan    (run_id, job, precogly_sha, tool, started, finished)
                              └─ finding (run_id, job, vulnerability, purl, ...)
                                      ▲
  findings-app ── lab_reader ─────────┘
```

1. **Why build a store.** Detection results (each attack case against each rule, per
   run, a hit, a miss or a false positive) have no home in an off-the-shelf findings
   store, and the core team needs one app for results and runs. SecObserve's
   matching logic is BSD-licensed (`LICENSE.txt`, read 2026-12-05) and can be
   borrowed with its notice kept, if the rule borrowed can be explained.
2. **Postgres on the findings box,** not RDS (managed backups, about $13/month more),
   and not reports in S3 parsed by the findings box (no database credential on the
   scanner box, but an ingest step to build).
3. **`lab_writer` can only insert.** The scanner box holds its password, from
   Secrets Manager, beside untrusted code. A compromised box can add a misleading run
   but cannot rewrite or delete history.
4. **`lab_reader` can only SELECT**, on `scan` and `finding`. It is the app's role
   ([The findings app](#the-findings-app)).
5. **The upload is psycopg's `COPY`,** the driver `lab worker` already holds, in
   one transaction per job. The report's values travel as `COPY` data, never as
   SQL, and psycopg converts `None` to NULL and lists to arrays, so `lab` writes
   no escaping of its own. A run takes a store beside its command runner: the
   real one connects as `lab_writer`, a dry run's prints what it would store,
   and the run tests' records the rows. Rejected: `psql` from the `postgres`
   image, the first upload. It kept the upload a `Command` the dry run printed,
   but it needed hand-written CSV and array quoting, a 169 MB image on the
   scanner box, and a second way into the store beside the worker's.
6. **What a finding keeps.** The identity columns (vulnerability, purl, package,
   version, severity and its source) and, from Trivy, `status` (checked against
   trivy-db's set: `unknown`, `not_affected`, `affected`, `fixed`,
   `under_investigation`, `will_not_fix`, `fix_deferred`, `end_of_life`),
   `fixed_version`, `title`, `description`, `cvss_score`, `cvss_vector`,
   `cvss_source`, `cwe[]`, `published`, `primary_url` and `refs[]`. Rows stored
   before 2026-12-06 have NULL in those.
7. **Why the advisory text is on `finding`, not a `vulnerability` table.** A shared
   table keyed by CVE would need an update when Trivy's database changes the text,
   and `lab_writer` can only insert. A table keyed by run and CVE keeps that, at the
   cost of a join the app does not need yet.
8. **Which CVSS.** Trivy reports a score per source. The source Trivy took the
   severity from had a V3 score for 17 of 878 vulnerabilities (Debian rates without
   one; `trivy-backend` at `891a2d7`). The parser takes V3 from NVD, then GHSA, then
   Red Hat, then any other source by name, and records which. Red Hat's score is for
   Red Hat's build of the package, so the app shows it with its source.
9. **Where a vulnerable package came from** is the `origin` column, from the image
   layer Trivy says added it:

   | layer | package type | origin | who fixes it |
   |---|---|---|---|
   | in the base image | any | `base` | a newer base image |
   | added by Precogly's Dockerfile | OS (`deb`, `apk`, `rpm`) | `dockerfile` | Precogly's Dockerfile: install less, or build in a stage that is not shipped |
   | added by Precogly's Dockerfile | any other | `dependency` | Precogly's lockfile |

   A layer is the base image's when its diff ID is among the layers of the image
   the Dockerfile's target stage starts from, following `FROM <stage>` aliases to
   the first name that is not a stage (`python:3.12-slim` for the backend,
   `nginx:alpine` for the frontend). `lab` records those layers beside each image
   tar when it builds the image, while the base it built from is still local.

   Rejected: the package type alone, used until 2026-12-06. In `trivy-backend` at
   Precogly `27d8ae2` it labelled 702 findings "base image" that came from the
   packages Precogly's Dockerfile adds with `apt-get install gcc libpq-dev`. It
   labelled 6 findings "application" that came from the Python image's own `pip`
   and `setuptools`.

   Rejected: telling Precogly's layers by their history comment (none for
   Precogly's, `buildkit.dockerfile.v0` for the Python image's). The comment
   depends on the builder the scanner box happens to run.

   Rows stored before the column existed have NULL; for those the app falls back
   to the package type.
10. **A finding's identity across runs** is the vulnerability plus the purl without
    its version. The purl carries the installed version, so matching on the whole
    purl would show an upgrade that leaves a CVE open as one finding fixed and
    another new.

### Code findings

Semgrep and `trivy-config` report a rule matched at a place in Precogly's
repository, not a vulnerable package, so their findings go in a second table,
`code_finding`. Its columns: the rule, its title and message, the repository path,
the start and end lines (NULL for a finding about a whole file), severity, the
matched code, CWE and OWASP tags, and references. `lab_writer` may insert into it
and `lab_reader` may read it, as for `finding`.

1. **Identity across runs** is the rule, the path, and the matched code with its
   whitespace collapsed, plus an index among identical matches in one file, in line
   order. Line numbers stay out of it, so a finding keeps its identity when lines
   above it are added or removed. Semgrep's own fingerprint uses the same parts,
   but its SARIF writes "requires login" in place of the fingerprint unless the
   scan is logged in to Semgrep's service: all 32 results at Precogly `27d8ae2`. In
   that run rule, path and code told apart 29 of 32; the other three pairs were the
   same code matched twice in a file, which the index separates. `lab` hashes these
   parts into the `key` column, the table's identity within a run.
2. **Severity** uses the same five values as `finding`. Semgrep gives a rule a SARIF
   level and no score: `error` is high, `warning` medium, `note` low, as Semgrep
   maps its own ERROR, WARNING and INFO. Trivy's misconfiguration severity is
   stored as Trivy writes it.
3. **Paths** are repository paths: `lab` strips `/in/precogly-source/`, so a
   finding's path does not depend on where the source was mounted.
4. **`trivy-config` runs `trivy config` on the source,** which at `27d8ae2` checks
   the two Dockerfiles: 4 failures, 2 high. Precogly has no Terraform. Trivy does
   not check compose files. It reports only failures unless asked for passes with
   `--include-non-failures`, which the job leaves off.

Rejected: generalizing `finding` to hold both. Its purl, package and version are
NOT NULL and part of its primary key; making them nullable gives up the guarantee
that every package finding can be matched across runs.

What it costs:

- Rewriting the matched lines in place (a reformat, a renamed variable) shows as
  one finding gone and one new.

### App findings

ZAP baseline and the Schemathesis harness report a rule matched against the
running Precogly, not at a package or a line of source, so their findings go
in a third table, `app_finding`: the rule, its title and description, where it
matched (a request, or a list of URLs), the evidence, severity, confidence,
CWE, and references. Neither job stored anything before this: both ran in
every full run and their reports stayed in the run's directory, which `lab`
prunes.

1. **ZAP's report.** Its traditional JSON lists alerts, each with its
   instances: URL, method, parameter, evidence. At Precogly `27d8ae2`
   (2026-12-06) the baseline scan raised 15 alerts over 56 instances, all about
   response headers and caching: 4 medium (the CSP's `unsafe-inline` and
   wildcard directives), 8 low (missing HSTS, `X-Content-Type-Options`,
   Permissions-Policy and the Cross-Origin headers, a versioned `Server`
   header), 3 informational.
2. **One finding per ZAP alert,** with its URLs as a list beside it. Per URL
   would make the findings churn: ZAP reports Vite's hashed bundles
   (`/assets/index-BW57Itdg.js`), whose names change with every frontend
   build, so each deploy would show those findings gone and new again. Most
   tools surveyed on 2026-12-06 do the same: DefectDojo and SecObserve make
   one finding per alert, and ZAP's own GitHub Actions compare runs per alert.
   GitLab's ZAP analyzer makes one per URL but merges about 35 noisy rules,
   CSP and `X-Content-Type-Options` among them, into one finding with no path,
   to stop this churn.
3. **Identity across runs** is the alert's `alertRef`, not its plugin id.
   ZAP's CSP rule (plugin 10055) raises four different alerts, `10055-4` to
   `10055-13`, which a plugin id would merge into one; the GitHub Actions and
   ZAP's SARIF report key by plugin id and merge them. Severity stays out of
   the identity, as it does in GitLab, so a rule whose risk changes between
   ZAP versions updates its finding rather than showing one gone and one new.
   ZAP's rules set each `alertRef` by hand in their source, and the CSP rule's
   rewrite onto a new parser in September 2026 (zap-extensions `c5b83e9`) kept
   every alert on its ref: the wildcard directive stayed `-4`, `script-src`
   with `unsafe-inline` `-5`.
4. **A partial fix shows in the URL count.** A finding is gone only when no URL
   raises it, which is right for these alerts: a header is set once, in Caddy
   or Django, and a URL still failing means the problem is still there. So that
   a partial fix or a new failing page is not silent, the app shows a
   finding's URL count against the previous run's (`5 → 3 URLs`).
5. **Severity.** ZAP's risk codes map high, medium and low to the same three,
   and informational to a new sixth value, `info`, below `low`. Every tool
   surveyed keeps informational alerts as their own lowest level; none drops
   them or files them as low. The app shows an Info tile, and Info in the
   charts, only for a tool that reports it. The tab's badge still counts
   critical and high only. Info is teal, validated beside low's blue in both
   themes. Adding it changes the `severity` check on all three tables and the
   app's severity list, colours and charts.
6. **The harness's report** is SARIF with the request as the location
   (`GET /api/assets/{id}`), keyed by route and never by object id (job
   contract, item 10), so its findings are one per rule and request and need
   no URL list. `lab.tools.sarif` reads it once it accepts a location that is not a
   file. Its first stored report is still to be read.

Rejected: putting the route in `code_finding.path`. The app would link it to a
file on GitHub that does not exist, and a URL list and evidence have no column
there.

What it costs:

- A fix on one page of several does not show as gone, only as a lower URL
  count.
- A third shape the app's table, CSV export and drawer each handle.
- `info` is a sixth severity every view has to place.

### Run comparison

The app compares a run with the latest earlier run of the same job, by start time,
when the page is read: each finding is new or not, its first-seen date is the job's
earliest run holding it, and the previous run's findings missing from this one are
listed as gone. Nothing is stored, so this is a view, not a lifecycle with
suppression. Checked 2026-12-06: `trivy-backend` twice at Precogly `27d8ae2` gave 899
findings, 0 new, 0 gone. The query computes the identity key once per row and joins
on it; a correlated subquery per finding grew with runs times findings (80 ms
against 45 ms over five stored runs of 898, Postgres 18.7, 2026-12-06).

What it costs:

- No backups. The volume survives a replacement of the box, not its own deletion.
- Every parser and every matching rule is the lab's to maintain. `lab` and the app
  depend on more of Trivy's JSON than a standard format would expose: a field Trivy
  renames becomes NULL, not an error, except `Status`, which the schema checks.
- The advisory text repeats per package: CVE-2025-69720 is stored four times in the
  fixture. 898 findings is still well under a megabyte.
- A package renamed under the same CVE shows as one finding gone and one new.
- The guard against CRUD that grows: nothing goes into the store until a job needs
  it, and suppression waits for a person who needs to record one.

## The findings app

One Node 24 process on the findings box serves a JSON API and the React UI. The code
is in `app/`.

```text
  core team ── Access ── tunnel ── cloudflared ──► 127.0.0.1:8080  findings-app container
                                                    ├─ checks Cf-Access-Jwt-Assertion
                                                    ├─ /api/*  ── lab_reader ──► findings-db
                                                    └─ /*      the built React bundle
```

1. **One TypeScript process.** The UI is React, so a TypeScript server keeps one
   toolchain, one image and one port. Node runs the server's TypeScript directly by
   stripping types. Rejected: a Python API beside `lab`. `lab` only writes, so there
   is little to share, and the row shape would be written once per language either
   way.
2. **Argus's components are copied, not depended on.** `FindingsTable`,
   `DetailDrawer`, `SeverityBadge` and the shadcn primitives under them came from
   Argus's web package and were rewritten for the store's rows: Argus's
   `PackageFinding` is a Dependabot alert grouped with its fix PR, and its severities
   are GitHub's. Fixes in Argus do not flow here.
3. **Every request is checked against Access's JWT.** The app verifies
   `Cf-Access-Jwt-Assertion` against the team's signing keys
   (`https://benchshed.cloudflareaccess.com/cdn-cgi/access/certs`), with the team as
   issuer and the findings application's AUD tag as audience, allowing 60 s of clock
   skew, and refuses the request otherwise. The app listens on 127.0.0.1 only, so
   cloudflared is the only path to it; the check keeps that true if a second path
   appears.
4. **`lab_reader`'s password is set at every boot,** from `openssl rand`, and written
   only to the app's root-only env file. Rejected: a Secrets Manager secret as for
   `lab_writer`, whose user is on another box. The app runs where the password is
   set, so a secret would add an IAM grant and nothing else.
5. **Deployed at a commit, built on the box.** `findings-app-deploy <commit>`,
   written by user data, builds this repository's `app/` at that commit with
   BuildKit, restarts the container and records the commit on the store's volume, so
   a replaced box redeploys it. The operator runs it through SSM Run Command.
   Rejected: an image in GHCR or ECR, which needs a CI workflow or a push from the
   laptop for a rollback the lab does not need yet.
6. **What it shows.** The sections are tabs across the top, named for the kind of
   scan: SCA, SAST, IaC and DAST, and later the agents'. A security reader knows
   those names already; a line under each heading says what it means for
   Precogly, for anyone else. Each tool keeps its own name beside its title
   (item 3 of [Starting a run](#starting-a-run)), so a section with several tools
   still says which one found what. Rejected: names for where a scan points
   ("Images", "Code", "Running app"), which left ZAP's place unclear. A job's
   definition names its section. Sections grow
   slowly while tools keep being added, so a tab per tool would not stay usable;
   rejected for that reason: a tab per job, which this app had until 2026-12-06.
   Within a section, a tool's findings take the same shape as its neighbours',
   because the section groups them by kind: the Trivy image jobs both report a
   vulnerable package, and a second SAST tool would report a rule matched at a
   place in the source as Semgrep does. Trivy's config checks have the same shape
   as Semgrep's findings but get their own IaC section, because they judge how
   Precogly is built rather than its code. So a section is one table across
   its tools, with a Tool column and a chip per tool carrying its count. Choosing
   one chip narrows the table to that tool, and only then does the run picker
   appear, listing that tool's runs newest first.

   The app opens on an Overview tab, before the sections: one row per tool, with
   its section, its latest run, its counts by severity, and its new and gone
   against its previous run. A row opens that tool. Without it, what the other
   sections hold is unknown until each tab is opened. A tab's badge is its
   critical and high count, in red, or its total, muted, when it has neither,
   so a section with findings never looks empty: DAST's 15 ZAP alerts
   on 2026-12-06 had no critical or high, and its tab showed no number.

   Runs belong to a tool, so "new" and "gone" are worked out per tool, each run
   against that tool's previous run, and the section shows each tool's latest
   run. The section, the tool and the run are in the URL
   (`?section=code&tool=semgrep&run=<run id>`), so a link opens the same view.
   Tools that keep history put it behind the thing scanned: SonarQube Cloud lists
   a project's analyses on a separate Activity page, and GitHub code scanning
   opens on the default branch and has no view per scan (their docs, 2026-12-06).
   Rejected: a sidebar listing every run, which shows each job once per run and
   grows without end.

   For a run: counts per severity (each a filter), new and gone since the previous
   run, search, sortable columns, CSV export of the filtered rows, and a detail
   panel. The table shows 50 rows a page by default, with 10, 25 and 100 on
   offer as in MUI's table, the choice kept in the browser. Pages are sliced in
   the browser, which already
   holds the run for the tiles and filters; the largest run on 2026-12-06 was
   the backend image's 900 findings, so paging on the server would buy
   nothing yet. A package job adds the fix-available count, the Base image, Dockerfile
   and Dependencies tabs by `origin`, and in the panel the advisory text, CVSS and
   its vector. A code job's table shows the rule, the file and line, and the
   message; its panel adds the matched code and the OWASP categories. A run is
   under a thousand rows, so the API sends them all and the browser filters.
   References render as links only for http and https, since they come from
   scanner reports.

   The page widens to 1920 px. From 1536 px up, a finding's detail opens in a
   column beside the table rather than a dialog over it, so the list stays in
   view while it is read and the next row is one click away, as GitHub's code
   scanning and Linear's issue lists do; the selected row stays marked. At the
   same width the severity tiles and the top ten share a row, so the table
   starts higher. Below 1536 px the layout is the narrow one. Rejected: a
   sidebar of filters, which would repeat the tiles, chips and origin tabs.
7. **Charts,** above the table. Chosen from a
   survey of GitHub's security overview, GitLab's security dashboard,
   Dependency-Track, DefectDojo, Snyk, SonarQube, Semgrep's platform and
   SecObserve (their docs, 2026-12-06). Four ideas recur across them: open
   findings over time by severity, new against closed per period, the age of open
   findings, and a top ten by CWE, rule or advisory. Three of those fit what the
   store holds:
   1. **New and gone per run,** bars above and below a zero line, as GitHub's
      alert activity graph shows new and closed. It answers "did this run make
      things better", and works from a tool's second run. It shows once a chip
      picks one tool, because runs belong to a tool and a column is a run.
   2. **Open findings by severity per run,** stacked bars. The x axis is the run,
      not the date, as SonarQube's activity graph puts one point per analysis:
      with two to five irregular runs per tool (2026-12-06), a date axis would
      imply findings between runs that were never measured. It shows beside the
      chart above. Clicking a column in either opens that run.
   3. **Top ten by weakness,** horizontal bars: CWE and OWASP category for code,
      and for packages the packages with the most findings, split by whether a
      fix exists. It says where a fix removes the most, from a single run, so
      it ranks what the table shows: one tool's run or the whole section's.
      Each CWE and OWASP id is shown with its name and links to MITRE's or
      OWASP's page. The store keeps bare ids, so the app holds the names: OWASP's
      thirty written out, and CWE's built by `app/scripts/refresh_cwe_names.py`
      from MITRE's list at a pinned release (5.0), weaknesses and groupings
      both, since Trivy reports grouping ids. A popup with a description was
      rejected: those pages describe each weakness already.

   Left out: age of open findings, which first-seen dates only measure to the
   nearest run, so it waits for scheduled runs; mean time to remediate and net
   resolve rate, which are noise over a few runs; and charts built on triage
   states, SLAs or many projects, which the store does not have. The tiles
   already give the current count by severity, which every surveyed tool shows
   as a pie or donut.

8. **Theme.** Light, dark, or the system's, chosen from a menu behind an avatar
   of the signed-in address's initials, and kept in the browser's
   `localStorage`: it is a preference of one browser, so the store does not
   hold it. A script in the page's head sets the `dark` class before the first
   paint, so a dark page never flashes light while the bundle loads. A content
   security policy added later has to allow that script by its hash. The top
   bar stays dark in both. The charts' dark colours are their own steps,
   checked against the dark card (item 7), not the light ones lightened.
9. **What it leaves out,** from a survey of Dependency-Track, DefectDojo, SecObserve,
   Snyk, Harbor, OSV-Scanner and Dependabot (2026-12-06): exploit signals (EPSS, the
   KEV list), which need new data; triage states with a required comment, which need
   writes.

What it costs:

- Severities do not mean the same across tools: Semgrep's is the rule's level,
  Trivy's an advisory's rating. A section sorted by severity mixes the two, so
  the Tool column stays visible.
- A section's API returns its tools' latest runs together, a query per section
  rather than per run.
- A `t3.small` builds the bundle; a build that runs out of memory is a reason to
  move the build off the box, not to grow it.
- The findings box's clock has to be synced for JWT checks: Ubuntu's NTS pools in
  `sources.d/ubuntu-ntp-pools.sources` are unreachable (TCP 4460 is not allowed out),
  and with `authselectmode mix` chrony held back Amazon Time Sync while they were
  configured, so user data deletes that file.

### Starting a run

A Run button in the top bar opens a list of the jobs, all checked; Start queues a
run of the checked ones against the instance's commit, as `lab run` does. The
scanner box pulls the request, as CI runners (GitHub Actions self-hosted runners,
GitLab Runner, Buildkite agents) and Postgres job queues (graphile-worker, pg-boss,
River) do.

```text
 browser ──POST /api/run-requests──▶ app ──INSERT + NOTIFY──▶ run_request
                                                                   │
 scanner box: lab worker ◀──LISTEN, then claim (SKIP LOCKED)───────┘
      │ runs the jobs; copies each event into run_event as it is written;
      │ then sets status, run_id, error
      ▼
 scan, finding, code_finding, app_finding  (as any lab run)
```

1. **Pull, so the findings box gains no authority over the scanner.** Rejected: SSM
   Run Command from the findings box, which gives the internet-facing box AWS
   authority over the scanner box.
2. **`lab worker`** is a systemd service on the scanner box. It holds one psycopg
   connection as `lab_writer`, `LISTEN`s, and claims the oldest queued request with
   `SELECT ... FOR UPDATE SKIP LOCKED`. It also wakes every minute without a
   notification, so a `NOTIFY` sent while it was reconnecting is not lost. It starts
   the run as the `lab-run` unit, exactly as `lab run --remote` does
   ([Remote runs](#remote-runs)), so the unit's name keeps a requested run and a
   hand-started one from overlapping, and `--attach` and `--stop` work on both. While
   `lab-run` is busy, a request stays queued. The request records the run's nonce,
   so a worker that restarts mid-run waits for that unit and reads its events file
   rather than losing the result. Rejected: polling with the psql container, which
   starts a container for every poll and every status update.
3. **The jobs on offer come from the worker.** At start it replaces the rows of
   `lab_job` (name, title, tool, section, and which kind of findings it stores)
   with its own `lab jobs`, so the list shows what the installed `lab` can run,
   including jobs that never ran. The title says what the job looks at ("Backend
   image") and the tool which scanner runs ("Trivy"); the app shows them as
   "Backend image · Trivy". Both live in the job's TOML and both are required, so a
   new job brings its label in the change that adds it. Rejected: a map of labels
   in the app, which a new job would leave showing its raw name; and the tool
   written into the title as "(Trivy)", which two titles left out, and which the
   app could not filter or group by. The dialog groups jobs as
   the tabs do, and shows when each last ran and how long that took. A request names jobs; the worker refuses one naming a job it does
   not have.
4. **One request queued at a time,** enforced by a unique index over queued rows: a
   second Start while one waits is refused with a message. A run takes the
   instance's commit when it starts, so a second request queued behind the first
   would mostly repeat it.
5. **Who asked is recorded.** `requested_by` is the Access email; the app sets it
   from the token, never from the request body. The POST requires
   `application/json`, which a cross-site form cannot send without a CORS preflight.
6. **Roles.** `lab_reader` gains INSERT on `run_request`'s `jobs` and `requested_by`
   only, and SELECT on it, `lab_job` and `run_event`. `lab_writer` gains SELECT and
   UPDATE on `run_request`, INSERT and DELETE on `lab_job`, and INSERT on
   `run_event`; it still cannot read or change
   stored findings. A separate role for each would not narrow anything, because one
   process holds both credentials on each box.
7. **The latest request is a pill in the top bar,** beside Run: queued, running with
   how many jobs are done, or how it ended. The app polls it every five seconds
   while it is queued or running. The pill stays until the result has been seen in
   the drawer. Clicking it opens a drawer from the right with the run as steps, one
   per job: waiting, running with its elapsed time, or how it ended, what it stored
   and how long it took, with the error under a job that failed. Rejected: a strip
   under the top bar, which pushed every page down for the length of a run.
8. **Progress is the run's own events, copied into `run_event`.** Each time the
   worker checks on `lab-run` (every 10 s) it inserts the events file's new lines,
   keyed by request and line number, with `ON CONFLICT DO NOTHING`. A restarted
   worker resends the whole file and the store keeps one copy of each line. `DO
   NOTHING` needs only INSERT, so `lab_writer` stays insert-only on the table. The
   event is kept as written, in `jsonb`, so a field the events file gains needs no
   schema change. Rejected: a progress column on `run_request` that the worker
   overwrites, which is one table fewer but more UPDATE on the role the scanner
   holds. A run started by hand with `lab run --remote` has no request, so its
   progress shows only on the laptop that started it.
9. **A Requests page lists past requests,** newest first: the jobs, who asked, when it
   started, how long it took and how it ended. A row opens the request in the
   drawer, and the drawer links to the run.

What it costs:

- The schema change replaces the findings box, which keeps its data volume, and so
  did adding `run_event`. The new service replaces the scanner box, which loses its run directories (raw reports,
  already in the store) and its image cache.
- `lab` gains psycopg, its second dependency. The uploads moved onto it later
  (The findings store, item 5).

## The AI layer

Two additions and one stage, all additive. The order reflects value.

### An AI pentest agent as a sandboxed job

An autonomous LLM agent runs as one more job. An existing agent goes into the
container; none is written here. The deliverable is the sandbox around it, and that
sandbox is the AWS security lesson:

- an ephemeral task with a scoped IAM role: reach its target instance, write its S3
  prefix, nothing else
- egress-restricted so it cannot reach the instance metadata service, other
  instances, the base, or anything off its target (R6)
- no standing credentials, destroyed at the end of the run

"Isolation layer to run agents safely" is a posting phrase (ButterflyMX, recorded in
the AppSec plan).

### LLM triage over the store's findings

Phase 6b of the AppSec plan. An LLM reads the findings against a threat model of
Precogly and rates severity in context, flags likely false positives, and clusters
related findings. It reuses Precogly's BYOM stack, so it is provider-agnostic.

### AI red-team of Precogly's own AI

Phase 5b, run as a job: garak or promptfoo against the suggest path. It tests the AI
feature rather than using AI to test.

### The lab's own outbound LLM traffic

Once the lab makes its own LLM calls, its outbound traffic raises the same trust and
egress question as Precogly's BYOM path. The sandbox and its egress rules answer both
with one control.

## Build phases

Sequenced so the lab earns its existence with a real finding before it grows. Do not
add a second job type until the first finds a real defect end to end. The current
checklist is [`mvp.md`](mvp.md).

**Phase A: the MVP thread.** Done 2026-12-06. Three boxes; access through Cloudflare
Access, SSM and the VPC; `lab` storing `trivy-backend` and `trivy-frontend`; the
findings app behind Access.

**Phase B: the platform.** Private subnets and a NAT; jobs as Fargate tasks under the
same contract, writing to S3; a collector that writes to the store, taking the store
credential off the scanner box; the instance as a module created by name. Then Step
Functions and EventBridge in place of the manual trigger, and fan-out across
scanners. A second instance for feature testing (such as #585) needing only another
module call is the test of the module.

**Phase C: more coverage.** Semgrep (SAST), ZAP (authenticated DAST), Schemathesis
(API fuzz), each with a parser in `lab`, one per branch.

**Phase E: the AI layer.** The sandboxed agent job and its isolation, then LLM triage,
then the AI red-team job. (Phase D moved SecObserve to ECS and RDS; it went with
SecObserve.)

## Trade-offs

- **Cost is ongoing.** Phase A is three boxes (the instance and the scanner box
  `t3.medium`, the findings box `t3.small`), three public IPv4 addresses (about
  $3.60/month each), the store's EBS volume, a $0.50/month private zone and the
  domain. Every box can be stopped, but nobody sees findings while the findings box
  is down. From Phase B the NAT stands all the time, and a forgotten instance is the
  likeliest surprise on the bill.
- **Phase A teaches little AWS.** One public subnet, three EC2s, a handful of
  security group rules, a private zone, Secrets Manager, SSM and Identity Center.
  ECS waits for Phase B; ALB and RDS have no phase.
- **The phasing limits scope.** Phase A is a complete system on its own, and every
  later phase is optional.
- **The core team uses it, and it is not Precogly's code.** It is not a hosting
  offering.
- **The AI layer is the riskiest part.** Kept last and scoped to a job type. If it
  slips, the lab is complete without it.

## Resume evidence

The headline bullet, defensible cold: *built a security orchestration platform on
AWS that runs SAST, DAST, SCA and custom authorization pentest jobs against a
self-hosted target and lands normalized findings in a store of its own.*

- **A**: zero-ingress access (Cloudflare Access for people, SSM for shells, security
  group paths for scanners), a target deployed unattended from Precogly's own guide,
  an isolated scanner and agent box, scanner findings in the lab's own store and app.
- **B**: VPC design with private subnets, ECS/Fargate jobs, a collector, Terraform
  modules with per-instance state, Step Functions orchestration, EventBridge.
- **C**: SAST, DAST and SCA operated as automated jobs, each parsed into the store.
- **E**: an isolation layer to run agents safely, AI security, LLM-assisted triage.

No bullet may claim a phase not built, and none may imply the scanners found what
they did not.

## Rejected

Designs the lab built or wrote up in full and then left. Each is described in full
in `docs/design.md` at `3920790`, the last commit of the numbered-decision version.

| What | When | Why it left |
|---|---|---|
| DefectDojo as the findings record | 2026-09 to 2026-10-17 | Mostly unused weight (product types, engagements, SLAs) on a `t3.large` with Celery, Valkey and five containers |
| GitHub code scanning as the record | tried 2026-10-17 | The upload token needs write access to Precogly's real repository, from a box beside untrusted agents |
| SecObserve as the record | 2026-10-17 to 2026-12-05 | No place for detection results, and a third box. Its lifecycle check (a second upload gives 0 new, all updated, 0 resolved) is what the store's run comparison reproduces |
| The target on Fargate and RDS behind an ALB | 2026-09 to 2026-10-13 | A deployment nobody runs: each part broke a Precogly assumption, and fixing those took three successive decisions |
| A Tailscale subnet router, then Tailscale on each box | 2026-10-13 to 2026-12-05 | A client and a tailnet seat per person, long names, a node key on the target |
| A private lab CA, then `ts.net` certificates | 2026-10-13 to 2026-12-05 | A root on every machine; then tied to Tailscale |
| Fargate jobs and Step Functions in Phase A | 2026-09 to 2026-10-17 | Too much before the first finding; moved to Phase B |
| `lab findings`, `lab auth`, `lab open` | 2026-10 to 2026-12-05 | They read SecObserve and opened Tailscale names, and both left |
| secureCodeBox as the scan orchestrator | 2026-10-17 | Kubernetes only, a larger system than the boxes it would run scans between |

## Open questions

- **What is an instance's config?** The R3 fields are a first guess. Per-instance
  state needs a key scheme, and creating instances needs to be something 2–3 people
  can do. Read before building: GOAD's Instances and Provisioning docs, and Preevy,
  which runs compose previews on cheap VMs.
- Does a scan target run continuously or spin up per run? Under base and instances,
  that is "create an instance at the start of a run". Decide when Phase B lands.
- One AWS account, or a separate one for the agent jobs' blast radius? Revisit at
  Phase E.
- Which off-the-shelf AI agent goes in the sandbox? Deferred to Phase E on purpose:
  the sandbox is designed first.

## Decision numbers

Until 2026-12-06 this document was a list of numbered decisions, and commits and
user data still cite them. Where each one's content lives now:

| Cited as | Now |
|---|---|
| D1, D2, D4, D5, D6, D7, D10, D11, D15, D16 | [Rejected](#rejected) |
| D3 | [AWS services](#aws-services-and-the-learning-each-one-carries), last paragraph |
| D8, D9 | [The instance](#the-instance) |
| D12, D14 | [The scanner box and `lab`](#the-scanner-box-and-lab) |
| D13 | [The cross-tenant harness](#the-cross-tenant-harness), and [Which commit it runs](#which-commit-it-runs) |
| D17 | [Access](#access) |
| D18, D20 | [The findings store](#the-findings-store) |
| D19, D20 | [The findings app](#the-findings-app) |
