# Split DNS for the instance's one name. Publicly, precogly.<domain> is the
# tunnel's CNAME (cloudflare.tf); inside the VPC, this zone answers with the
# instance's private address, so the scanner box and cloudflared reach Caddy
# directly under the same name Caddy serves.
#
# The zone is the hostname itself, not the domain. A private zone for the whole
# domain would shadow every other name on it inside the VPC. Those names belong
# to other projects, which would stop resolving from here.
resource "aws_route53_zone" "precogly" {
  name    = local.precogly_fqdn
  comment = "Inside the VPC, the Precogly instance's name resolves to its private address."

  vpc {
    vpc_id = aws_vpc.main.id
  }
}

# A replaced instance gets a new private address, so the same apply updates
# this record.
resource "aws_route53_record" "precogly" {
  zone_id = aws_route53_zone.precogly.zone_id
  name    = local.precogly_fqdn
  type    = "A"
  # Arbitrary: short, so a replaced instance is reachable within a minute.
  ttl     = 60
  records = [aws_instance.precogly.private_ip]
}
