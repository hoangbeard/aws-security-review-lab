# Deliberately misconfigured AWS lab. Never apply this to an account that holds anything real.

terraform {
  required_version = ">= 1.7"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }
}

provider "aws" {
  region = var.region

  # Terraform refuses to run against any other account.
  allowed_account_ids = [var.lab_account_id]

  default_tags {
    tags = {
      Project     = "aws-security-review-lab"
      Environment = "lab"
    }
  }
}

locals {
  name          = "seclab"
  instance_type = "t4g.nano"
}
