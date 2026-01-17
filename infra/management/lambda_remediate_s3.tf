## zip archive 

data "archive_file" "remediate_s3_bpa_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/remediate_s3_bpa"
  output_path = "${path.module}/build/remediate_s3_bpa.zip"
}

# The Remediate_s3 lambda 

resource "aws_lambda_function" "remediate_s3_bpa" {
  function_name = "RemediateS3BPA"
  role          = aws_iam_role.remediate_s3_role.arn
  runtime       = "python3.11"
  handler       = "app.handler"
  timeout       = 60
  memory_size   = 256

  filename         = data.archive_file.remediate_s3_bpa_zip.output_path
  source_code_hash = data.archive_file.remediate_s3_bpa_zip.output_base64sha256

  environment {
    variables = {
      MEMBER_ASSUME_ROLE_NAME = var.member_remediation_role_name
    }
  }

  tags = var.default_tags
}

resource "aws_lambda_permission" "allow_sfn_invoke_s3" {
  statement_id  = "AllowStepFunctionInvokeS3Remediation"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate_s3_bpa.function_name
  principal     = "states.amazonaws.com"
  source_arn    = aws_sfn_state_machine.security_auto_remediator.arn
}
