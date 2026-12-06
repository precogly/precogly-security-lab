terraform {
  # Pinned rather than floating: a provider minor bump can change default
  # arguments on resources this project reads as teaching material, and a
  # silent diff in `plan` is the one thing that makes the diff untrustworthy.
  required_version = "~> 1.15"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }

    # Resolves the Precogly branch to a commit at plan time (precogly.tf).
    http = {
      source  = "hashicorp/http"
      version = "~> 3.0"
    }

    # The tunnel, its DNS record and the Access application (cloudflare.tf).
    # v5 renamed nearly every resource from v4, so examples written for v4 do
    # not apply here.
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }

    # The findings store's writer password (findings_store.tf).
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # State is local for Phase A. An S3 + DynamoDB backend is itself one of the
  # AWS lessons on the list, but bootstrapping it needs a bucket that Terraform
  # would have to create first, so it lands after the MVP thread closes rather
  # than as a chicken-and-egg detour ahead of the VPC.
  #
  # The state holds two credentials: the tunnel token (cloudflare.tf) and the
  # findings store's writer password (findings_store.tf). The state file stays on the operator's disk and is gitignored until it moves to an
  # encrypted S3 backend.
  # TODO(phase-b): move state to S3 with DynamoDB locking.
}

provider "aws" {
  region = var.region

  # Every resource carries these, so cost can be attributed per project when
  # the bill arrives and `terraform destroy` misses something.
  default_tags {
    tags = {
      Project   = var.project
      ManagedBy = "terraform"
    }
  }
}

# Reads CLOUDFLARE_API_TOKEN from the environment, so the token never sits in a
# file here. Run Terraform as `envchain terraform-lab terraform ...`. The token
# reaches only the lab's zone, plus Access and tunnels account-wide.
provider "cloudflare" {}
