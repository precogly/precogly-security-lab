output "precogly_url" {
  description = "Where people (through Cloudflare Access) and the scanner box (over the VPC) reach Precogly."
  value       = "https://${local.precogly_fqdn}"
}

output "findings_url" {
  description = "The findings app, through Cloudflare Access."
  value       = "https://${local.findings_fqdn}"
}

output "precogly_instance_id" {
  description = "For `aws ssm start-session --target`: a shell on the instance with no SSH key and no inbound rule."
  value       = aws_instance.precogly.id
}

output "scanner_instance_id" {
  description = "The scanner box. `ssh scanner` finds it by its Name tag (docs/setup.md); this is for `aws ssm start-session` when SSH is not set up."
  value       = aws_instance.scanner.id
}

output "findings_instance_id" {
  description = "The findings box, where cloudflared runs. For `aws ssm start-session --target`."
  value       = aws_instance.findings.id
}
