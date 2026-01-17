resource "aws_dynamodb_table" "remediation_policy" {
  name         = "RemediationPolicy"
  billing_mode = "PAY_PER_REQUEST"

  hash_key  = "pk"
  range_key = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  tags = var.default_tags
}

## Dynamodb Items

# Security group open to the world policy
resource "aws_dynamodb_table_item" "org_policy_sg_open_world" {
  table_name = aws_dynamodb_table.remediation_policy.name
  hash_key   = "pk"
  range_key  = "sk"

  item = jsonencode({
    pk          = { S = "ORG#${data.aws_organizations_organization.current.id}" }
    sk          = { S = "CONTROL#SG_OPEN_WORLD" }

    mode        = { S = "APPROVAL_REQUIRED" }
    mode_nonprd = { S = "ENFORCE" }
    mode_prod   = { S = "APPROVAL_REQUIRED" }

    notify      = { S = "slack-sec-prod" }
    owner       = { S = "security-team" }
  })
}

# S3 bucket BPA diabled policy
resource "aws_dynamodb_table_item" "org_policy_s3_bpa_disabled" {
  table_name = aws_dynamodb_table.remediation_policy.name
  hash_key   = "pk"
  range_key  = "sk"

  item = jsonencode({
    pk          = { S = "ORG#${data.aws_organizations_organization.current.id}" }
    sk          = { S = "CONTROL#S3_BPA_DISABLED" }

    mode        = { S = "APPROVAL_REQUIRED" }
    mode_nonprd = { S = "ENFORCE" }
    mode_prod   = { S = "APPROVAL_REQUIRED" }

    notify      = { S = "slack-sec-prod" }
    owner       = { S = "security-team" }
  })
}

# IAM access key compromised policy
resource "aws_dynamodb_table_item" "org_policy_iam_access_key_compromised" {
  table_name = aws_dynamodb_table.remediation_policy.name
  hash_key   = "pk"
  range_key  = "sk"

  item = jsonencode({
    pk          = { S = "ORG#${data.aws_organizations_organization.current.id}" }
    sk          = { S = "CONTROL#IAM_ACCESS_KEY_COMPROMISED" }

    mode        = { S = "APPROVAL_REQUIRED" }
    mode_nonprd = { S = "ENFORCE" }
    mode_prod   = { S = "APPROVAL_REQUIRED" }

    notify      = { S = "slack-sec-prod" }
    owner       = { S = "security-team" }
  })
}

# IAM role overpermissive policy
resource "aws_dynamodb_table_item" "org_policy_iam_role_overpermissive" {
  table_name = aws_dynamodb_table.remediation_policy.name
  hash_key   = "pk"
  range_key  = "sk"

  item = jsonencode({
    pk          = { S = "ORG#${data.aws_organizations_organization.current.id}" }
    sk          = { S = "CONTROL#IAM_ROLE_OVERPERMISSIVE" }

    mode        = { S = "APPROVAL_REQUIRED" }
    mode_nonprd = { S = "ENFORCE" }
    mode_prod   = { S = "APPROVAL_REQUIRED" }

    notify      = { S = "slack-sec-prod" }
    owner       = { S = "security-team" }
  })
}
