# Every rule, one resource each, grouped by the group it attaches to, written
# out rather than looped so each group's whole reach can be read in one place.
#
# NOTE: a rule's description may hold only a-z, A-Z, 0-9, spaces and
# ._-:/()#,@[]+=&;{}!$*. EC2 rejects anything else, apostrophes included, and
# only at apply; `terraform validate` and `plan` pass.
#
# Deliberately absent:
#
# - A rule for DNS. "You cannot filter traffic to or from the Amazon DNS server
#   using network ACLs or security groups" — VPC User Guide, *Understanding
#   Amazon DNS*, under Rules and considerations. A :53 rule would do nothing.
#   The same holds for the instance metadata service and Amazon Time Sync, both
#   link-local.
# - Any `from_port`/`to_port` pair wider than a single port. A range here would
#   mean the port was not looked up.
# - An egress rule for box-to-box 443. Each box's 443 egress already allows any
#   destination; the instance's ingress rules below decide who gets in.
#
# Every box has the same two egress rules for the internet: 443 for AWS APIs
# (Secrets Manager, SSM), package repositories, image registries and GitHub,
# and 80 for Ubuntu's EC2 package mirrors, which are plain HTTP; apt checks
# signatures, not the transport.

# The Precogly instance.

resource "aws_vpc_security_group_ingress_rule" "precogly_from_scanner" {
  security_group_id            = aws_security_group.precogly.id
  referenced_security_group_id = aws_security_group.scanner.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "Scanners reach Caddy directly"
}

resource "aws_vpc_security_group_ingress_rule" "precogly_from_findings" {
  security_group_id            = aws_security_group.precogly.id
  referenced_security_group_id = aws_security_group.findings.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "cloudflared forwards requests from people to Caddy"
}

resource "aws_vpc_security_group_egress_rule" "precogly_https" {
  security_group_id = aws_security_group.precogly.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "Packages, images, GitHub, Secrets Manager, SSM"
}

resource "aws_vpc_security_group_egress_rule" "precogly_http" {
  security_group_id = aws_security_group.precogly.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  description       = "Ubuntu apt mirrors"
}

# The scanner box. 443 also carries what makes this group wide: an agent's
# model API, and anything else on the internet an agent decides to fetch.

resource "aws_vpc_security_group_egress_rule" "scanner_https" {
  security_group_id = aws_security_group.scanner.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "The instance, packages, tools, model APIs, Secrets Manager, SSM"
}

resource "aws_vpc_security_group_egress_rule" "scanner_http" {
  security_group_id = aws_security_group.scanner.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  description       = "Ubuntu apt mirrors"
}

resource "aws_vpc_security_group_egress_rule" "scanner_to_findings_db" {
  security_group_id            = aws_security_group.scanner.id
  referenced_security_group_id = aws_security_group.findings.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "lab uploads findings to the store"
}

# The findings box.
#
# cloudflared connects to Cloudflare on 7844, over UDP for QUIC and TCP for
# HTTP/2, to region1.v2.argotunnel.com (198.41.192.0/24) and
# region2.v2.argotunnel.com (198.41.200.0/24). From Cloudflare's "Tunnel with
# firewall" page, modified 2026-10-12, read 2026-12-05:
# https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/
# If Cloudflare adds addresses outside these ranges, the tunnel stops
# connecting and people get Cloudflare's error page; `journalctl -u
# cloudflared` on the box names the address it tried.

resource "aws_vpc_security_group_egress_rule" "findings_tunnel_quic_region1" {
  security_group_id = aws_security_group.findings.id
  cidr_ipv4         = "198.41.192.0/24"
  ip_protocol       = "udp"
  from_port         = 7844
  to_port           = 7844
  description       = "cloudflared over QUIC, region1"
}

resource "aws_vpc_security_group_egress_rule" "findings_tunnel_quic_region2" {
  security_group_id = aws_security_group.findings.id
  cidr_ipv4         = "198.41.200.0/24"
  ip_protocol       = "udp"
  from_port         = 7844
  to_port           = 7844
  description       = "cloudflared over QUIC, region2"
}

# TCP is cloudflared's fallback when UDP is blocked on the path.
resource "aws_vpc_security_group_egress_rule" "findings_tunnel_http2_region1" {
  security_group_id = aws_security_group.findings.id
  cidr_ipv4         = "198.41.192.0/24"
  ip_protocol       = "tcp"
  from_port         = 7844
  to_port           = 7844
  description       = "cloudflared over HTTP/2, region1"
}

resource "aws_vpc_security_group_egress_rule" "findings_tunnel_http2_region2" {
  security_group_id = aws_security_group.findings.id
  cidr_ipv4         = "198.41.200.0/24"
  ip_protocol       = "tcp"
  from_port         = 7844
  to_port           = 7844
  description       = "cloudflared over HTTP/2, region2"
}

resource "aws_vpc_security_group_egress_rule" "findings_https" {
  security_group_id = aws_security_group.findings.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "The instance, the cloudflared package repository, Secrets Manager, SSM"
}

resource "aws_vpc_security_group_egress_rule" "findings_http" {
  security_group_id = aws_security_group.findings.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  description       = "Ubuntu apt mirrors"
}

resource "aws_vpc_security_group_ingress_rule" "findings_db_from_scanner" {
  security_group_id            = aws_security_group.findings.id
  referenced_security_group_id = aws_security_group.scanner.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "lab on the scanner box uploads findings to Postgres"
}
