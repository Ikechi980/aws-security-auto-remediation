###############################################################################
# IAM Configuration for AWS Organization Security Auto-Remediation Platform
#
# Scope:
# - Cross-account execution model
# - EventBridge orchestration
# - Step Function invocation
#
# This file defines IAM trust and execution boundaries only.
# Detection and remediation logic remains centralized.
###############################################################################


###############################################################################
# Member Account: Single Execution Role (ASSUMED by management Lambdas)
###############################################################################

resource "aws_iam_role" "member_execution_role" {
  provider = aws.member
  name     = var.member_remediation_role_name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        AWS = [
          "arn:aws:iam::${data.aws_caller_identity.management.account_id}:role/RemediateSGLambdaRole",
          "arn:aws:iam::${data.aws_caller_identity.management.account_id}:role/RemediateS3BPALambdaRole",
          "arn:aws:iam::${data.aws_caller_identity.management.account_id}:role/RemediateIAMAccessKeyLambdaRole",
          "arn:aws:iam::${data.aws_caller_identity.management.account_id}:role/RemediateIAMRoleOverpermissiveLambdaRole"
        ]
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = var.default_tags
}

###############################################################################
# Member Account: Detection Permissions (READ-ONLY)
###############################################################################

data "aws_iam_policy" "sg_detection_readonly" {
  provider = aws.member
  name     = "SecurityAutoRemediatorSGDetectionReadOnly"
}

resource "aws_iam_role_policy_attachment" "attach_sg_detection_readonly" {
  provider   = aws.member
  role       = aws_iam_role.member_execution_role.name
  policy_arn = data.aws_iam_policy.sg_detection_readonly.arn
}

###############################################################################
# Member Account: Remediation Permissions (WRITE)
###############################################################################

data "aws_iam_policy" "sg_remediation_write" {
  provider = aws.member
  name     = "SecurityAutoRemediatorSGWrite"
}

resource "aws_iam_role_policy_attachment" "attach_sg_remediation_write" {
  provider   = aws.member
  role       = aws_iam_role.member_execution_role.name
  policy_arn = data.aws_iam_policy.sg_remediation_write.arn
}

data "aws_iam_policy" "s3_bpa_remediation_write" {
  provider = aws.member
  name     = "SecurityAutoRemediatorS3BPAWrite"
}

resource "aws_iam_role_policy_attachment" "attach_s3_bpa_remediation_write" {
  provider   = aws.member
  role       = aws_iam_role.member_execution_role.name
  policy_arn = data.aws_iam_policy.s3_bpa_remediation_write.arn
}

resource "aws_iam_policy" "iam_access_key_remediation_write" {
  provider = aws.member
  name     = "SecurityAutoRemediatorIAMAccessKeyWrite"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "iam:UpdateAccessKey",
        "iam:ListAccessKeys",
        "iam:GetUser"
      ]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "attach_iam_access_key_remediation_write" {
  provider   = aws.member
  role       = aws_iam_role.member_execution_role.name
  policy_arn = aws_iam_policy.iam_access_key_remediation_write.arn
}

resource "aws_iam_policy" "iam_role_overpermissive_remediation_write" {
  provider = aws.member
  name     = "SecurityAutoRemediatorIAMRolePolicyWrite"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "iam:GetRole",
        "iam:ListAttachedRolePolicies",
        "iam:DetachRolePolicy",
        "iam:ListRolePolicies",
        "iam:DeleteRolePolicy"
      ]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "attach_iam_role_overpermissive_remediation_write" {
  provider   = aws.member
  role       = aws_iam_role.member_execution_role.name
  policy_arn = aws_iam_policy.iam_role_overpermissive_remediation_write.arn
}

###############################################################################
# Management Account: Step Function Execution Role
###############################################################################

resource "aws_iam_role" "sfn_role" {
  name = "SecurityAutoRemediatorStateMachineRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "states.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.default_tags
}

resource "aws_iam_role_policy" "sfn_invoke_lambdas" {
  role = aws_iam_role.sfn_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.normalize_event.arn,
          aws_lambda_function.lookup_policy.arn,
        aws_lambda_function.remediate_sg.arn,
        aws_lambda_function.remediate_s3_bpa.arn,
        aws_lambda_function.remediate_iam_access_key.arn,
        aws_lambda_function.remediate_iam_role_overpermissive.arn,
        aws_lambda_function.format_notification.arn,
        aws_lambda_function.dry_run_sg.arn
      ]
    },
      {
        Effect = "Allow"
        Action = ["sns:Publish"]
        Resource = aws_sns_topic.security_notifications.arn
      }
    ]
  })
}

###############################################################################
# Management Account: EventBridge → Step Function Role (ORG BUS ONLY)
###############################################################################

resource "aws_iam_role" "eventbridge_start_sfn_mgmt" {
  name = "EventBridgeStartSFNFromOrgBus"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "eventbridge_start_sfn_mgmt_policy" {
  role = aws_iam_role.eventbridge_start_sfn_mgmt.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["states:StartExecution"]
      Resource = aws_sfn_state_machine.security_auto_remediator.arn
    }]
  })
}

###############################################################################
# Member Account: EventBridge → Org Bus Forwarding Role
###############################################################################

resource "aws_iam_role" "member_eventbridge_put_events" {
  provider = aws.member
  name     = "MemberEventBridgePutEventsToMgmt"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "member_eventbridge_put_events_policy" {
  provider = aws.member
  role     = aws_iam_role.member_eventbridge_put_events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["events:PutEvents"]
      Resource = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
    }]
  })
}

###############################################################################
# Management Account: Remediation Lambda Roles
###############################################################################

resource "aws_iam_role" "remediate_sg_lambda_role" {
  name = "RemediateSGLambdaRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "remediate_sg_logs" {
  role       = aws_iam_role.remediate_sg_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediate_sg_assume_member" {
  role = aws_iam_role.remediate_sg_lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = "arn:aws:iam::*:role/${var.member_remediation_role_name}"
    }]
  })
}

###############################################################################
# Management Account: S3 BPA Remediation Lambda Role
###############################################################################

resource "aws_iam_role" "remediate_s3_role" {
  name = "RemediateS3BPALambdaRole"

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

resource "aws_iam_role_policy" "remediate_s3_bpa_policy" {
  role = aws_iam_role.remediate_s3_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "s3:GetBucketPublicAccessBlock",
        "s3:PutBucketPublicAccessBlock"
      ]
      Resource = "arn:aws:s3:::*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "remediate_s3_logs" {
  role       = aws_iam_role.remediate_s3_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediate_s3_assume_member" {
  role = aws_iam_role.remediate_s3_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = "arn:aws:iam::*:role/${var.member_remediation_role_name}"
    }]
  })
}

###############################################################################
# Management Account: IAM Access Key Remediation Lambda Role
###############################################################################

resource "aws_iam_role" "remediate_iam_access_key_role" {
  name = "RemediateIAMAccessKeyLambdaRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "remediate_iam_access_key_logs" {
  role       = aws_iam_role.remediate_iam_access_key_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediate_iam_access_key_assume_member" {
  role = aws_iam_role.remediate_iam_access_key_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = "arn:aws:iam::*:role/${var.member_remediation_role_name}"
    }]
  })
}

###############################################################################
# Management Account: IAM Role Overpermissive Remediation Lambda Role
###############################################################################

resource "aws_iam_role" "remediate_iam_role_overpermissive_role" {
  name = "RemediateIAMRoleOverpermissiveLambdaRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "remediate_iam_role_overpermissive_logs" {
  role       = aws_iam_role.remediate_iam_role_overpermissive_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediate_iam_role_overpermissive_assume_member" {
  role = aws_iam_role.remediate_iam_role_overpermissive_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = "arn:aws:iam::*:role/${var.member_remediation_role_name}"
    }]
  })
}
