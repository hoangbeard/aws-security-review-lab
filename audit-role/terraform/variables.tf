variable "trusted_principal_arn" {
  description = "AWS principal of the reviewer who may assume the role."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:(root|role/.+|user/.+)$", var.trusted_principal_arn))
    error_message = "Must be the ARN of an account root, a role or a user."
  }
}

variable "external_id" {
  description = "External ID sent to you by the reviewer."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@:/-]{16,128}$", var.external_id))
    error_message = "16 to 128 characters; letters, digits and _+=,.@:/- only."
  }
}

variable "expires_at" {
  description = "The role cannot be used after this UTC time, for example 2027-01-31T00:00:00Z."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.expires_at))
    error_message = "Must be a UTC time such as 2027-01-31T00:00:00Z."
  }
}

variable "role_name" {
  type    = string
  default = "SecurityReviewAudit"
}

variable "max_session_duration" {
  description = "Longest time, in seconds, that one set of temporary credentials stays valid."
  type        = number
  default     = 3600

  validation {
    condition     = var.max_session_duration >= 3600 && var.max_session_duration <= 14400
    error_message = "Must be between 3600 and 14400."
  }
}

variable "region" {
  description = "Region used for the provider. IAM itself is global."
  type        = string
  default     = "us-east-1"
}
