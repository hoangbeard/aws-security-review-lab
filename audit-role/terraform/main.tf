# The same role as ../cloudformation/security-review-access.yaml, for clients who manage AWS as code.

terraform {
  required_version = ">= 1.7"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
}

data "aws_partition" "current" {}

resource "aws_iam_role" "audit" {
  name                 = var.role_name
  description          = "Read-only role for an AWS security review. Expires automatically."
  max_session_duration = var.max_session_duration

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.trusted_principal_arn }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "sts:ExternalId" = var.external_id }
        DateLessThan = { "aws:CurrentTime" = var.expires_at }
      }
    }]
  })

  tags = { Purpose = "security-review" }
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.audit.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "view_only_access" {
  role       = aws_iam_role.audit.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/job-function/ViewOnlyAccess"
}

# Also stops sessions that were opened before the expiry date.
resource "aws_iam_role_policy" "deny_after_expiry" {
  name = "DenyAfterExpiry"
  role = aws_iam_role.audit.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Action    = "*"
      Resource  = "*"
      Condition = { DateGreaterThan = { "aws:CurrentTime" = var.expires_at } }
    }]
  })
}
