# How people reach Precogly and the findings app: a browser, an emailed
# one-time PIN, and a Cloudflare tunnel (docs/design.md, "Access").
#
#   browser ──► Cloudflare edge ──► Access: is this email allowed?
#                                     │ yes
#                                     ▼
#                        tunnel (cloudflared on the findings box dials out;
#                                nothing in the VPC accepts from the internet)
#                                     │
#                                     ▼
#                        https://precogly.<domain> inside the VPC, which the
#                        private zone (private_dns.tf) resolves to the instance
#
# Scanners never take this path. They resolve the same name to the instance's
# private address and reach its Caddy directly, so nothing sits between a
# scanner and what the guide serves.

locals {
  precogly_fqdn = "${var.precogly_hostname}.${var.domain}"
  findings_fqdn = "${var.findings_hostname}.${var.domain}"
}

data "cloudflare_zone" "lab" {
  filter = {
    name = var.domain
  }
}

# Remotely managed (config_src = "cloudflare"): the ingress rules live in
# Cloudflare and are set below, so the box runs cloudflared with a token and no
# config file. One tunnel for the lab alone; other projects on the domain get
# their own, so revoking this one touches nothing else.
resource "cloudflare_zero_trust_tunnel_cloudflared" "lab" {
  account_id = var.cloudflare_account_id
  name       = var.project
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "lab" {
  account_id = var.cloudflare_account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.lab.id

  config = {
    ingress = [
      {
        hostname = local.precogly_fqdn
        # The origin is the instance's own name, so Caddy sees the Host and SNI
        # it serves. no_tls_verify, because Caddy's certificate comes from
        # `tls internal`, whose root nothing trusts (docs/design.md, "Access", item 8).
        service = "https://${local.precogly_fqdn}"
        origin_request = {
          no_tls_verify = true
        }
      },
      # The findings app, on the same box as cloudflared, published on
      # loopback only (findings-user-data.sh.tftpl).
      {
        hostname = local.findings_fqdn
        service  = "http://localhost:8080"
      },
      # The required catch-all: any other hostname routed here gets a 404.
      {
        service = "http_status:404"
      },
    ]
  }
}

resource "cloudflare_dns_record" "precogly" {
  zone_id = data.cloudflare_zone.lab.zone_id
  name    = local.precogly_fqdn
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.lab.id}.cfargotunnel.com"
  proxied = true
  # 1 is "automatic", the only value Cloudflare accepts for a proxied record.
  ttl     = 1
  comment = "precogly-seclab tunnel; managed by Terraform"
}

resource "cloudflare_dns_record" "findings" {
  zone_id = data.cloudflare_zone.lab.zone_id
  name    = local.findings_fqdn
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.lab.id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
  comment = "precogly-seclab tunnel; managed by Terraform"
}

# The emailed one-time PIN. The dashboard offers it with nothing configured,
# but the API listed no identity providers, so it is declared here for
# allowed_idps to reference.
resource "cloudflare_zero_trust_access_identity_provider" "pin" {
  account_id = var.cloudflare_account_id
  name       = "One-time PIN"
  type       = "onetimepin"
  config     = {}
}

# Who Access lets in is a list kept in the dashboard, not in Terraform, so the
# people on it change without an apply. Terraform finds it by name. Reading
# lists needs the token's Zero Trust Read permission.
data "cloudflare_zero_trust_lists" "email" {
  account_id = var.cloudflare_account_id
  type       = "EMAIL"
}

locals {
  access_list_ids = [for list in data.cloudflare_zero_trust_lists.email.result : list.id if list.name == var.access_list]
}

resource "cloudflare_zero_trust_access_policy" "people" {
  account_id = var.cloudflare_account_id
  name       = "${var.project} people"
  decision   = "allow"
  include    = [{ email_list = { id = one(local.access_list_ids) } }]

  lifecycle {
    # A deleted or renamed list fails the plan here. Without the check the
    # policy would get a null ID, and Cloudflare's answer to that is not
    # documented.
    precondition {
      condition     = length(local.access_list_ids) == 1
      error_message = "Expected one Zero Trust email list named \"${var.access_list}\", found ${length(local.access_list_ids)}. Create it in the dashboard (Zero Trust, My Team, Lists) or set access_list."
    }
  }
}

# Every path is behind Access, Precogly's /mcp and OAuth endpoints included. An
# MCP client cannot pass the PIN page, and no MCP client uses the lab. If one
# ever needs to, a second application on those paths with a bypass policy
# opens them.
resource "cloudflare_zero_trust_access_application" "precogly" {
  account_id                = var.cloudflare_account_id
  name                      = "Precogly (security lab)"
  type                      = "self_hosted"
  domain                    = local.precogly_fqdn
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.pin.id]
  auto_redirect_to_identity = true
  # Arbitrary: a working day. Longer means fewer PIN emails; shorter means a
  # removed address keeps its session for less time.
  session_duration = "24h"

  policies = [{
    id         = cloudflare_zero_trust_access_policy.people.id
    precedence = 1
  }]
}

# The findings app, with the same people and session as Precogly's. Its AUD
# tag goes to the findings box, where the app refuses any token issued for
# another application.
resource "cloudflare_zero_trust_access_application" "findings" {
  account_id                = var.cloudflare_account_id
  name                      = "Findings (security lab)"
  type                      = "self_hosted"
  domain                    = local.findings_fqdn
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.pin.id]
  auto_redirect_to_identity = true
  session_duration          = "24h"

  policies = [{
    id         = cloudflare_zero_trust_access_policy.people.id
    precedence = 1
  }]
}

# The token cloudflared runs with. Terraform reads it and writes it to a secret
# the findings box reads at boot, so the token is in Terraform state. Filling
# it by hand, as the Tailscale keys were, would keep it out of state, but
# anyone with the API token can fetch it again, so that buys nothing.
data "cloudflare_zero_trust_tunnel_cloudflared_token" "lab" {
  account_id = var.cloudflare_account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.lab.id
}

resource "aws_secretsmanager_secret" "tunnel_token" {
  name                    = "${var.project}/tunnel-token"
  description             = "cloudflared's token for the lab tunnel. Written by Terraform, read by the findings box at boot."
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "tunnel_token" {
  secret_id     = aws_secretsmanager_secret.tunnel_token.id
  secret_string = data.cloudflare_zero_trust_tunnel_cloudflared_token.lab.token
}
