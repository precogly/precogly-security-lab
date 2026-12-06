# One group per box. A security group is a label that rules attach to. No group
# below carries a rule inline: every rule is its own resource in
# security_group_rules.tf.
#
# AWS gives a new group an allow-all egress rule, and the provider removes it
# when it creates the group, so a group has no egress until a rule resource
# adds one. Every destination a box may reach is therefore written down.
#
# Nothing on the internet reaches any box. The only inbound rules admit other
# groups, never an address range:
#
#   people ── Cloudflare ── tunnel ──► findings box (cloudflared) ──┐
#                          (dialled out by cloudflared)             │ :443
#   scanner box ────────────────────────────────────────────────────┼──► instance's Caddy
#   scanner box ── :5432 ──► findings box (Postgres, the store)     │
#   operator ── SSM Session Manager ──► any box (dialled out by     │
#                                       the SSM agent; no rule)     │
#   the internet ───────────────────────────────────────────────► (nothing)
#
# A rule naming a group as its source matches traffic from any interface in
# that group, so a replaced box keeps its access with no rule changing.
#
# A group's `description` is immutable. Changing one forces the group to be
# replaced, which cannot happen while an instance holds a network interface in
# it, so these describe the group's role rather than its current rules.
#
# NOTE: the instance's description still says "reached only over the
# tailnet", from before Cloudflare Access replaced Tailscale. It stays wrong rather than force a replacement.

resource "aws_security_group" "precogly" {
  name        = "${var.project}-precogly"
  description = "Precogly instance: reached only over the tailnet"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project}-precogly" }
}

# The scanner box runs scanners and AI agents, which is untrusted code. Inside
# the VPC it reaches only the instance's 443, since no other group admits it.
# Its internet reach is its 443 egress rule in security_group_rules.tf, which
# is wide because an agent has to reach its model's API.
# TODO(phase-b): narrow the scanner's egress, so an agent that escapes its job
# cannot reach any internet host.
resource "aws_security_group" "scanner" {
  name        = "${var.project}-scanner"
  description = "Scanner box: scanners and AI agents, untrusted code"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project}-scanner" }
}

# The findings box holds the tunnel's credential, kept off the instance so a
# compromised target cannot impersonate the lab's front door (docs/design.md, "Access").
resource "aws_security_group" "findings" {
  name        = "${var.project}-findings"
  description = "Findings box: cloudflared, and later the findings app"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project}-findings" }
}
