# F01: IAM user with full administrator rights.
# No access key and no console password are created, so nobody can sign in as this user.
resource "aws_iam_user" "admin" {
  name = "${local.name}-admin-user"
}

resource "aws_iam_user_policy" "allow_all" {
  name = "allow-everything"
  user = aws_iam_user.admin.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# F02: any principal in this account can assume the role, with no MFA or other condition.
# The role can only reach the lab data bucket.
resource "aws_iam_role" "broad_trust" {
  name = "${local.name}-broad-trust-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.lab_account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "broad_trust" {
  name = "lab-data-access"
  role = aws_iam_role.broad_trust.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
    }]
  })
}

# F12: no account password policy. Nothing to create: a new account has none.
