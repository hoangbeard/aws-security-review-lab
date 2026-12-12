variable "lab_account_id" {
  description = "ID of the dedicated lab account. Type it by hand: it guards against applying to the wrong account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.lab_account_id))
    error_message = "lab_account_id must be exactly 12 digits."
  }
}

variable "region" {
  description = "Region for the lab resources."
  type        = string
  default     = "us-east-1"
}
