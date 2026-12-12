output "role_arn" {
  description = "Send this value to your reviewer."
  value       = aws_iam_role.audit.arn
}

output "expires_at" {
  description = "Access ends at this time."
  value       = var.expires_at
}
