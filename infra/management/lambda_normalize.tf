data "archive_file" "normalize_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/normalize"
  output_path = "${path.module}/build/normalize.zip"
}

resource "aws_iam_role" "normalize_lambda_role" {
  name = "NormalizeEventLambdaRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "lambda.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })

  tags = var.default_tags
}

resource "aws_iam_role_policy_attachment" "normalize_lambda_basic_logs" {
  role       = aws_iam_role.normalize_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "normalize_event" {
  function_name = "NormalizeSecurityEvent"
  role          = aws_iam_role.normalize_lambda_role.arn

  runtime = "python3.12"
  handler = "app.handler"

  filename         = data.archive_file.normalize_zip.output_path
  source_code_hash = data.archive_file.normalize_zip.output_base64sha256

  timeout     = 10
  memory_size = 256

  tags = var.default_tags
}
