data "archive_file" "remediate_sg_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/remediate_sg"
  output_path = "${path.module}/build/remediate_sg.zip"
}

resource "aws_lambda_function" "remediate_sg" {
  function_name = "RemediateSGOpenWorld"
  role          = aws_iam_role.remediate_sg_lambda_role.arn
  runtime       = "python3.11"
  handler       = "app.handler"

  filename         = data.archive_file.remediate_sg_zip.output_path
  source_code_hash = data.archive_file.remediate_sg_zip.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      MEMBER_ASSUME_ROLE_NAME = var.member_remediation_role_name
    }
  }

  tags = var.default_tags
}
