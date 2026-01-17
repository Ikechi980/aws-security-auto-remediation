data "archive_file" "format_notification_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/format_notification"
  output_path = "${path.module}/build/format_notification.zip"
}

resource "aws_iam_role" "format_notification_lambda_role" {
  name = "FormatNotificationLambdaRole"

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

resource "aws_iam_role_policy_attachment" "format_notification_logs" {
  role       = aws_iam_role.format_notification_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "format_notification" {
  function_name = "FormatSecurityNotification"
  role          = aws_iam_role.format_notification_lambda_role.arn
  runtime       = "python3.11"
  handler       = "app.handler"

  filename         = data.archive_file.format_notification_zip.output_path
  source_code_hash = data.archive_file.format_notification_zip.output_base64sha256

  timeout     = 10
  memory_size = 128

  tags = var.default_tags
}
