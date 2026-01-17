resource "aws_dynamodb_table" "remediation_approvals" {
  name         = "RemediationApprovals"
  billing_mode = "PAY_PER_REQUEST"

  hash_key = "requestId"

  attribute {
    name = "requestId"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  tags = var.default_tags
}
