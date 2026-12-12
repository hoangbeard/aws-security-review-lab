# F09: a secret stored in a Lambda environment variable. The value is fake.
# The function has no trigger and no URL, so nothing ever calls it.
data "archive_file" "app" {
  type        = "zip"
  output_path = "${path.module}/.terraform/lambda.zip"

  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return {\"ok\": True}\n"
  }
}

resource "aws_iam_role" "lambda" {
  name = "${local.name}-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_lambda_function" "app" {
  function_name    = "${local.name}-app"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.13"
  handler          = "index.handler"
  filename         = data.archive_file.app.output_path
  source_code_hash = data.archive_file.app.output_base64sha256

  environment {
    variables = {
      DB_PASSWORD = "FAKE-password-for-lab-only" # gitleaks:allow
    }
  }
}
