data "archive_file" "lookup_policy_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/lookup_policy"
  output_path = "${path.module}/build/lookup_policy.zip"
}

resource "aws_iam_role" "lookup_policy_lambda_role" {
  name = "LookupPolicyLambdaRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.default_tags
}

resource "aws_iam_role_policy_attachment" "lookup_policy_logs" {
  role       = aws_iam_role.lookup_policy_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "lookup_policy_dynamodb_read" {
  role = aws_iam_role.lookup_policy_lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem"]
      Resource = aws_dynamodb_table.remediation_policy.arn
    }]
  })
}

resource "aws_iam_role_policy" "lookup_policy_org_tags" {
  role = aws_iam_role.lookup_policy_lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "organizations:ListTagsForResource"
        ]
        Resource = "*"
      }
    ]
  })
}


resource "aws_lambda_function" "lookup_policy" {
  function_name = "LookupRemediationPolicy"
  role          = aws_iam_role.lookup_policy_lambda_role.arn
  runtime       = "python3.12"
  handler       = "app.handler"

  filename         = data.archive_file.lookup_policy_zip.output_path
  source_code_hash = data.archive_file.lookup_policy_zip.output_base64sha256

  timeout     = 10
  memory_size = 256

  environment {
    variables = {
      POLICY_TABLE   = aws_dynamodb_table.remediation_policy.name
      ORG_ID         = data.aws_organizations_organization.current.id
      PROD_TAG_KEY   = "Environment"
      PROD_TAG_VALUE = "prod"
    }
  }

  tags = var.default_tags
}
