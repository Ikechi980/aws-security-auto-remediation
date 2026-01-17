data "aws_organizations_organization" "current" {}

data "aws_caller_identity" "management" {}

data "aws_organizations_account" "member" {
  account_id = var.member_account_id
}
