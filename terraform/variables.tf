variable "region" {
  description = "AWS region for every resource in this configuration. The subnet's AZ is derived from it."
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Name prefix for all resources, and the value of the Project tag."
  type        = string
  default     = "precogly-seclab"
}

variable "vpc_cidr" {
  description = "IPv4 range for the VPC. /16 leaves room for Phase B's private /20s."
  type        = string
  default     = "10.0.0.0/16"
}

variable "domain" {
  description = "The Cloudflare zone the lab's names live in. Shared with projects outside the lab, so the lab only ever touches the hostnames it names."
  type        = string
  default     = "benchshed.com"
}

variable "precogly_hostname" {
  description = "First label of the instance's name: people and scanners both reach https://<precogly_hostname>.<domain>. Public DNS, so it must not carry anything sensitive."
  type        = string
  default     = "precogly"
}

variable "findings_hostname" {
  description = "First label of the findings app's name, https://<findings_hostname>.<domain>. Public DNS, so it must not carry anything sensitive."
  type        = string
  default     = "findings"
}

variable "access_team" {
  description = "The Zero Trust team name, the <team> in <team>.cloudflareaccess.com. The findings app checks that Access tokens were issued by it."
  type        = string
  default     = "benchshed"
}

variable "cloudflare_account_id" {
  description = "The Cloudflare account that owns the zone, the tunnel and the Access application (dashboard, account home, Account ID)."
  type        = string
}

variable "access_emails" {
  description = "Email addresses Cloudflare Access lets in, each by an emailed one-time PIN. Kept in terraform.tfvars, out of the repository."
  type        = list(string)

  validation {
    # An empty include list would make the Access policy match nobody, which
    # Cloudflare accepts; the failure would show up only at the login page.
    condition     = length(var.access_emails) > 0
    error_message = "access_emails needs at least one address, or nobody can log in."
  }
}

variable "operator_ssh_public_key" {
  description = "The operator's SSH public key, one line, installed for `ubuntu` on the scanner box. SSH reaches the box over SSM Session Manager, so the key alone opens nothing from the internet."
  type        = string

  validation {
    condition     = can(regex("^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+( .*)?$", trimspace(var.operator_ssh_public_key)))
    error_message = "operator_ssh_public_key is one public key line, such as the contents of ~/.ssh/id_ed25519.pub."
  }
}

variable "precogly_branch" {
  description = "Branch of precogly/precogly to deploy. Resolved to a commit SHA on every plan, so an apply after a push to it replaces the instance."
  type        = string
  default     = "main"
}
