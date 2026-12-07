# Setup

Installing the lab, in order. The reasoning is in [`design.md`](design.md).

```text
  1. Accounts          Cloudflare zone, API token, AWS profile      once
  2. Terraform         terraform.tfvars, init, apply                once, then on change
  3. SSH over SSM      a ~/.ssh/config entry for the scanner box    once per laptop
  4. Check             reachability and isolation                   after every change
  5. lab               installed at a commit on the scanner box     after the box is created
```

## Prerequisites

- An AWS account and an IAM Identity Center user with a CLI profile; this guide
  calls it `benchshed`. Run `aws sso login --profile benchshed` when it expires,
  and `export AWS_PROFILE=benchshed`. Terraform's default region is `us-east-1`.
- Terraform 1.15 (`versions.tf` pins `~> 1.15`).
- The Session Manager plugin: `brew install --cask session-manager-plugin`.
- [envchain](https://github.com/sorah/envchain), to keep the Cloudflare API token
  in the macOS keychain rather than a file.

## 1. Accounts

**Cloudflare.**
1. Register the domain at Cloudflare. The lab's names are `<name>.benchshed.com`.
2. Create the Zero Trust organization. The Free plan covers 50 users.
3. Create an account API token with these permissions:
   - account-wide: **Cloudflare One Connector: cloudflared** Write, **Access:
     Apps and Policies** Write, and **Access: Organizations, Identity
     Providers, and Groups** Write, for the PIN login method; and **Zero
     Trust** Read, to find the people list by name;
   - zone `benchshed.com` only: **DNS** Edit and **Zone** Read.
4. Store the token: `envchain --set terraform-lab CLOUDFLARE_API_TOKEN`.
5. Create the people list: Zero Trust, My Team, Lists, an **Emails** list named
   `lab-core-team`, with your own address in it. Terraform's plan fails until it
   exists.

**AWS.** Nothing beyond the profile. Terraform creates everything else.

## 2. Terraform

`terraform/terraform.tfvars` is gitignored and holds what differs per operator:

```hcl
cloudflare_account_id   = "..."                        # dashboard, account home
operator_ssh_public_key = "ssh-ed25519 AAAA... you"    # contents of your .pub file
```

```sh
cd terraform
terraform init
envchain terraform-lab terraform plan -out=lab.tfplan
envchain terraform-lab terraform apply lab.tfplan
```

The apply creates the network, the three boxes, the tunnel with its DNS record,
the Access application and the private zone. Nothing needs filling in by hand
afterwards: the findings box reads the tunnel token Terraform stored, and the
other two boxes need no credential at all. The state holds that token, so keep
`terraform.tfstate` off shared disks.

Check every plan for `aws_instance.*` replacements. Two things cause one with no
change of your own:

- **A push to Precogly's `main`.** The branch is resolved to a commit on every plan,
  so the next apply after a push rebuilds the instance and its database.
- **An edit to a `*-user-data.sh.tftpl` file, comments included.** The rendered
  script is the box's user data.

To watch a boot:

```sh
aws ssm start-session --target "$(terraform -chdir=terraform output -raw precogly_instance_id)"
sudo tail -f /var/log/cloud-init-output.log
```

A box that finishes prints `Precogly is up at …`, `scanner box is up; …` or
`findings box is up; …` as its last line. Precogly takes several minutes to build.

## 3. SSH over SSM

`ssh scanner` reaches the scanner box through SSM Session Manager, with no inbound
port. Add this to `~/.ssh/config`:

```text
Host scanner
  User ubuntu
  HostKeyAlias scanner
  ProxyCommand sh -c 'aws ssm start-session --document-name AWS-StartSSHSession --parameters portNumber=%p --target "$(aws ec2 describe-instances --filters Name=tag:Name,Values=precogly-seclab-scanner Name=instance-state-name,Values=running --query "Reservations[0].Instances[0].InstanceId" --output text)"'
```

The instance ID is looked up by its Name tag on every connection, so a replaced
box needs no edit. `HostKeyAlias` keeps one `known_hosts` entry across
replacements, which works because every scanner box restores the same host keys.
With `AWS_PROFILE` unset, add `--profile benchshed` to both `aws` commands.

## 4. Check

From your laptop, in a browser: `https://precogly.benchshed.com` asks for your
email, mails a PIN, then shows Precogly's login. An address not in
`lab-core-team` gets no PIN.

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://precogly.benchshed.com/   # 302, to Access's login
ssh scanner true && echo ok
```

From the scanner box, the name resolves to the instance's private address and
Caddy answers directly:

```sh
getent ahostsv4 precogly.benchshed.com | head -1                          # a 10.0.x.x address
curl -sk -o /dev/null -w '%{http_code}\n' https://precogly.benchshed.com/  # 200
```

From the instance, over SSM, the scanner box's port 22 must not answer: the
security groups admit nothing into the scanner box.

```sh
nc -z -w 5 <scanner private IP> 22 && echo "OPEN: check the security groups" || echo closed
```

From the internet, every box's public address is closed on every port.

## 5. Install `lab` on the scanner box

`lab` is installed at an exact commit of this repository, so the box runs code
you can name. The box's first boot already installed uv, at the version
`lab/pyproject.toml` requires, and created `/var/lib/lab`. Over `ssh scanner`, to
install or move to a commit:

```sh
uv tool install --force \
  "git+https://github.com/precogly/precogly-security-lab@<commit>#subdirectory=lab"
lab jobs                          # every job loads
lab run zap-baseline --dry-run    # reads real values, changes nothing
sudo systemctl restart lab-worker # the worker loads the new jobs and code
```

Restarting `lab-worker` during a run is safe: the run's nonce names its events
file, so the restarted worker finds the run, waits for it, and records its
outcome. Requests queued meanwhile wait until the run ends.

`lab` and `uv` are linked into `/usr/local/bin`, so one-shot commands work too:
`ssh scanner lab run zap-baseline`.

## 6. Scan from your laptop

Install `lab` on your laptop the same way, then run the jobs on the scanner box:

```sh
lab run --all --remote       # runs on the box, and follows it
lab run --remote --attach    # follow a run in progress
lab run --remote --stop      # stop it; the job running then leaves no report
```

Reports stay on the box, in `/var/lib/lab/runs/<run-id>/<job>/`. A job whose
report `lab` can parse also writes its findings to the store, which the findings
app shows (step 7); as of 2026-12-06 that is `trivy-backend`, `trivy-frontend`, `trivy-config`,
`semgrep` and `zap-baseline`. Copy a
report off with `scp scanner:/var/lib/lab/runs/<run-id>/<job>/<report> .`.

The run is a systemd unit on the box, so Ctrl-C or a dropped connection stops only
the display; attach again to pick it up. One run goes at a time, and a second
`--remote` says whose run is going and since when. The box runs the jobs of the
`lab` installed there, so install the same commit on both (step 5).

## 7. Deploy the findings app

The findings box builds the app from this repository at a commit you name, and
keeps that commit on the store's volume, so a replaced box redeploys it. The
commit has to be pushed to GitHub. From your laptop:

```sh
commit=$(git rev-parse HEAD)
aws ssm send-command \
  --instance-ids "$(terraform -chdir=terraform output -raw findings_instance_id)" \
  --document-name AWS-RunShellScript \
  --parameters "commands=[\"findings-app-deploy $commit\"]" \
  --query Command.CommandId --output text
```

Follow it with `aws ssm get-command-invocation --command-id <id> --instance-id
<findings box>`; the build takes a few minutes on the first run. Then open
`terraform output -raw findings_url` and sign in with the emailed PIN.

## Using it

| | |
|---|---|
| Precogly | `https://precogly.benchshed.com`, through Access, then `admin@precogly.dev` / `admin123` (or `analyst@`, `contoso@`) |
| Scanner box | `ssh scanner` |
| Any box | `aws ssm start-session --target <instance id>` (`terraform output` lists them) |

Adding a person is adding their address to the `lab-core-team` list in the
Cloudflare dashboard (Zero Trust, My Team, Lists). No apply is needed, and they
log in with an emailed PIN like everyone else.

The boxes bill while running. Stop them when idle:

```sh
aws ec2 stop-instances --instance-ids $(terraform -chdir=terraform output -json \
  | jq -r '[.precogly_instance_id, .scanner_instance_id, .findings_instance_id] | map(.value) | join(" ")')
```

cloudflared starts again by itself after a stop; Precogly does not, because its
compose file has no restart policy. After starting the boxes, over SSM on the
instance:

```sh
cd /home/ubuntu/precogly && sudo -u ubuntu docker compose -f docker-compose.workshop.yml up -d
```
