data "archive_file" "remediate_iam_access_key_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/remediate_iam_access_key"
  output_path = "${path.module}/build/remediate_iam_access_key.zip"
}

resource "aws_lambda_function" "remediate_iam_access_key" {
  function_name = "RemediateIAMAccessKey"
  role          = aws_iam_role.remediate_iam_access_key_role.arn
  runtime       = "python3.11"
  handler       = "app.handler"

  filename         = data.archive_file.remediate_iam_access_key_zip.output_path
  source_code_hash = data.archive_file.remediate_iam_access_key_zip.output_base64sha256

  timeout     = 60
  memory_size = 256

  environment {
    variables = {
      MEMBER_ASSUME_ROLE_NAME = var.member_remediation_role_name
    }
  }

  tags = var.default_tags
}
