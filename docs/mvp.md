# MVP

The lab's MVP is one scanner, `trivy-backend`, running through `lab` into the lab's own
findings store and shown in a findings app behind Cloudflare Access. SecObserve and
Tailscale are both gone by the end of it.

This order replaces D18's, which built the detection-results store first and moved
scanner findings over last. The detection loop now waits until one scanner works end
to end. Phase A's milestone, the cross-tenant harness finding #226, #227 or #405, is
parked rather than dropped: the harness keeps its job definition and runs again once
schemathesis moves to the store.

## Steps

Each step is its own branch, in this order.

```text
  4. delete SecObserve ──► 1. access (D17) ──► 2. store + upload ──► 3. findings app
     done first              no dependency       trivy-backend         behind Access
```

Step 4 moved to the front on 2026-12-05. It was last so that SecObserve would hold
the findings until the store could. Nothing reads the findings before step 3.
Deleting SecObserve first also leaves one box fewer for step 1 to move off
Tailscale. Its findings were exported before it was deleted. Until step 2, reports
stay in the run's directory on the scanner box.

### 1. Access: Cloudflare Access, SSM shells, and Tailscale removed

Nothing here depends on the store, so it goes first.

Before building, settle D17's prerequisites:

- [x] Buy the domain, registered at Cloudflare (D17 open question 2): `benchshed.com`.
- [x] Create the Zero Trust organization (Free plan), team `benchshed`. Login is the
      email one-time PIN Cloudflare enables by default; no GitHub OAuth app.
- [x] Choose the certificate scanners see (D17 open question 1): Caddy's
      `tls internal`, with verification off in every TLS-speaking job and in
      `cloudflared` toward the instance.
- [x] Move the operator off the root access keys to IAM Identity Center, which SSM
      needs: organization instance in us-east-1, user `alvin` with
      AdministratorAccess, CLI profile `benchshed`. Terraform and `lab` pick it up
      from `AWS_PROFILE=benchshed`; neither names a profile.
- [ ] Deactivate the root access key, then delete it after a week with nothing
      broken.

Then:

- [x] Create the findings box with only `cloudflared` on it. D17 puts the tunnel there
      so a compromised instance holds no tunnel credential; the box gets the findings
      app in step 3.
- [x] Tunnel and Access application in Terraform, through the Cloudflare provider,
      with a policy listing each guest's email address for `precogly.<domain>`.
- [x] `ssh <box>` over SSM Session Manager as a `ProxyCommand`.
- [x] Scanner box to the instance's Caddy on 443 over the VPC, allowed by a security
      group rule. One name for both paths: a Route 53 private zone answers
      `precogly.<domain>` with the instance's private address inside the VPC, so
      `ALLOWED_HOSTS` and Caddy list one name (decided 2026-12-05).
- [x] Remove Tailscale: `command/tailscale.py`, `lab open`, `command/clipboard.py`,
      the tailnet lookups in `main.py` and `run.py`, and the tailnet steps in every
      user-data script.

Done when a guest reaches `precogly.<domain>` with an emailed one-time PIN and nothing
installed, `ssh scanner` works with no inbound port open, and no box runs `tailscaled`.

### 2. Store and upload

- [x] A findings table: run, job, commit, package, installed version, CVE, severity.
      Postgres on the findings box, its data on a volume that outlives the box
      (`terraform/findings_store.tf`, `findings-schema.sql`).
- [x] Parse Trivy's report. Trivy's own JSON rather than the CycloneDX D14 chose:
      CycloneDX keeps every source's rating but not the severity Trivy chose, and
      re-deriving it means copying trivy-db's precedence list (decided 2026-12-06).
- [x] `lab run trivy-backend` writes to the store as the run's last step, in one
      transaction, as `lab_writer`, which can insert and nothing else.

Done when one `trivy-backend` run lands exactly the (vulnerability, package) pairs in
its report. The 786 D14's spike counted came from an older commit and Trivy database,
so it cannot be the target. Met 2026-12-06: run `20261206T054121Z-891a2d7` stored
898 rows, and `jq` counts 898 pairs in the same report.

### 3. Findings app

- [x] An API over the store.
- [x] Argus's `FindingsTable` and `DetailDrawer` over that API, at `findings.<domain>`.
      Argus's Firebase auth and its `FleetTriage` model stay behind: the model is
      shaped around a Dependabot alert and its fix PR.
- [x] The app verifies the JWT Access signs (`Cf-Access-Jwt-Assertion`) on every
      request and takes the user from it.
- [x] What a finding needs to be acted on (D20): fix status and version, CVSS,
      CWE, advisory text and links; base image apart from application; new and gone
      against the job's previous run; filters, sorting and CSV export.

Done when a guest sees step 2's run in the app, and a request without a valid JWT is
refused. Done on 2026-12-06.

### 4. Delete SecObserve

- [x] Export what to keep with `lab findings` first: the history of semgrep, zap,
      schemathesis and `trivy-frontend` goes with the box. 919 findings, plus the
      newest nightly dump, kept outside the repository.
- [x] CLI: `auth.py`, `findings.py`, `command/secobserve.py`, and the upload step in
      `run.py`. Reports stay in the run's directory.
- [x] `sarif.py` stays, less its SecObserve-specific parts. Semgrep and schemathesis
      need the same preparation when they move to the store. (Deleted 2026-12-06
      while unused; it is in git at `00d21b3` for when Semgrep moves.)
- [x] Terraform: `secobserve.tf`, its user-data script, and the nightly S3 backup.
- [x] README and `docs/setup.md` stop describing SecObserve. Tailscale goes in step 1.
- [x] Empty the backup bucket by hand, then apply. The bucket has no `force_destroy`,
      so the apply cannot delete it while it holds versions.

Done when `terraform plan` shows no SecObserve resources and `lab run --all` finishes
with no SecObserve to talk to.

## After the MVP

One item at a time, each its own branch:

1. A second upload of the same report gives 0 new, all updated, 0 resolved. The
   new/updated/resolved lifecycle starts here. Done 2026-12-06 by D20's comparison
   with the previous run: `trivy-backend` twice at Precogly `27d8ae2` gave 899
   findings, 0 new, 0 gone.
2. `trivy-frontend`, then semgrep, schemathesis and zap, one per branch.
   `trivy-frontend` stores its findings as of 2026-12-06.
3. The detection loop: MCP tool-call events in OCSF from Precogly, hand-written
   indirect-injection cases, and Sigma rules scored against them.
4. Starting a run from the app.
