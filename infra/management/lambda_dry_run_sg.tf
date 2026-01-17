data "archive_file" "dry_run_sg_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/dry_run_sg"
  output_path = "${path.module}/build/dry_run_sg.zip"
}

resource "aws_iam_role" "dry_run_sg_lambda_role" {
  name = "DryRunSGRemediationLambdaRole"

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

resource "aws_iam_role_policy_attachment" "dry_run_sg_logs" {
  role       = aws_iam_role.dry_run_sg_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "dry_run_sg" {
  function_name = "DryRunSGRemediation"
  role          = aws_iam_role.dry_run_sg_lambda_role.arn
  runtime       = "python3.12"
  handler       = "app.handler"

  filename         = data.archive_file.dry_run_sg_zip.output_path
  source_code_hash = data.archive_file.dry_run_sg_zip.output_base64sha256

  timeout     = 10
  memory_size = 256

  tags = var.default_tags
}
