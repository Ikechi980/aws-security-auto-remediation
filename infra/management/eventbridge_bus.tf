###############################################################################
# Organization-Level EventBridge Configuration (Management + Member Accounts)
#
# This file defines the complete EventBridge routing model for the
# AWS Organization Security Auto-Remediation Platform.
#
# What this file does:
# - Creates a custom organization EventBridge bus in the Management account
# - Allows member accounts to forward CloudTrail events to the org bus
# - Defines management-account rules that match security events
#   (Security Group open to world, S3 Block Public Access disabled)
# - Starts the centralized Step Function from the management account
# - Defines member-account rules that detect events and forward them
#
# Key design principles:
# - All detection happens via CloudTrail events
# - All orchestration and enforcement starts in the management account
# - Member accounts never host remediation logic
# - Explicit event bus scoping is enforced everywhere
###############################################################################


###########################################################
# Custom organization EventBridge bus (Management Account)
# This bus is the single entry point for all security events
###########################################################

resource "aws_cloudwatch_event_bus" "org_security_events" {
  name = "org-security-events"
}

# Allow member accounts to publish events to the org event bus
resource "aws_cloudwatch_event_bus_policy" "allow_member_put" {
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "AllowMemberPutEvents"
      Effect = "Allow"
      Principal = {
        AWS = "*"
      }
      Action   = "events:PutEvents"
      Resource = aws_cloudwatch_event_bus.org_security_events.arn
      Condition = {
        StringEquals = {
          "aws:PrincipalOrgID" = data.aws_organizations_organization.current.id
        }
      }
    }]
  })
}

##############################################################
# Management account rule:
# Detect Security Groups opened to the world on the org bus
##############################################################

resource "aws_cloudwatch_event_rule" "sg_open_world_mgmt" {
  name           = "sg-open-world-on-org-bus"
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

# Management account target:
# Start the centralized Step Function when the rule matches
resource "aws_cloudwatch_event_target" "org_bus_to_sfn" {
  rule           = aws_cloudwatch_event_rule.sg_open_world_mgmt.name
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  arn            = aws_sfn_state_machine.security_auto_remediator.arn
  role_arn       = aws_iam_role.eventbridge_start_sfn_mgmt.arn
}


###############################################################################
# Member account rule:
# Detect Security Group ingress opened to the world
# This rule runs ONLY in member accounts and forwards events upstream
###############################################################################

resource "aws_cloudwatch_event_rule" "sg_open_world_member" {
  provider    = aws.member
  name        = "sg-open-world-detection"
  description = "Detect SG ingress open to the world"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

# Member account target:
# Forward matching events to the management account org event bus
resource "aws_cloudwatch_event_target" "member_to_mgmt_bus" {
  provider = aws.member
  rule     = aws_cloudwatch_event_rule.sg_open_world_member.name

  arn      = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
  role_arn = aws_iam_role.member_eventbridge_put_events.arn
}


###############################################################################
# Management account rule:
# Detect S3 Block Public Access disabled events on the org bus
###############################################################################

resource "aws_cloudwatch_event_rule" "s3_bpa_disabled_mgmt" {
  name           = "s3-bpa-disabled-on-org-bus"
  description    = "Match S3 BPA disabled events arriving on org-security-events"
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName = [
        "PutBucketPublicAccessBlock",
        "DeletePublicAccessBlock"
      ]
    }
  })
}

# Management account target:
# Start the centralized Step Function for S3 BPA violations
resource "aws_cloudwatch_event_target" "org_bus_s3_to_sfn" {
  rule           = aws_cloudwatch_event_rule.s3_bpa_disabled_mgmt.name
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  arn            = aws_sfn_state_machine.security_auto_remediator.arn
  role_arn      = aws_iam_role.eventbridge_start_sfn_mgmt.arn
}


###############################################################################
# Member account rule:
# Detect S3 Block Public Access configuration changes
###############################################################################

resource "aws_cloudwatch_event_rule" "s3_bpa_disabled_member" {
  provider    = aws.member
  name        = "s3-bpa-disabled-detection"
  description = "Detect S3 Block Public Access disabled"

  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName = [
        "PutBucketPublicAccessBlock",
        "DeletePublicAccessBlock"
      ]
    }
  })
}

# Member account target:
# Forward S3 BPA events to the management account org event bus
resource "aws_cloudwatch_event_target" "s3_bpa_member_to_mgmt_bus" {
  provider = aws.member
  rule     = aws_cloudwatch_event_rule.s3_bpa_disabled_member.name

  arn      = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
  role_arn = aws_iam_role.member_eventbridge_put_events.arn
}


###############################################################################
# Management account rule:
# Detect GuardDuty compromised IAM access key findings on the org bus
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_key_compromised_guardduty_mgmt" {
  name           = "iam-key-compromised-guardduty-on-org-bus"
  description    = "Match GuardDuty compromised IAM access key findings"
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      type = ["CredentialAccess:IAMUser/CompromisedCredentials"]
    }
  })
}

resource "aws_cloudwatch_event_target" "org_bus_guardduty_to_sfn" {
  rule           = aws_cloudwatch_event_rule.iam_key_compromised_guardduty_mgmt.name
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  arn      = aws_sfn_state_machine.security_auto_remediator.arn
  role_arn = aws_iam_role.eventbridge_start_sfn_mgmt.arn
}

###############################################################################
# Member account rule:
# Detect GuardDuty compromised IAM access key findings
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_key_compromised_guardduty_member" {
  provider    = aws.member
  name        = "iam-key-compromised-guardduty-detection"
  description = "Detect GuardDuty compromised IAM access key findings"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      type = ["CredentialAccess:IAMUser/CompromisedCredentials"]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_member_to_mgmt_bus" {
  provider = aws.member
  rule     = aws_cloudwatch_event_rule.iam_key_compromised_guardduty_member.name

  arn      = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
  role_arn = aws_iam_role.member_eventbridge_put_events.arn
}


###############################################################################
# Management account rule:
# Detect Security Hub compromised credential findings on the org bus
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_key_compromised_securityhub_mgmt" {
  name           = "iam-key-compromised-securityhub-on-org-bus"
  description    = "Match Security Hub compromised credentials findings"
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Types       = ["TTPs/CompromisedCredentials"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "org_bus_securityhub_to_sfn" {
  rule           = aws_cloudwatch_event_rule.iam_key_compromised_securityhub_mgmt.name
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  arn      = aws_sfn_state_machine.security_auto_remediator.arn
  role_arn = aws_iam_role.eventbridge_start_sfn_mgmt.arn
}

###############################################################################
# Member account rule:
# Detect Security Hub compromised credentials findings
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_key_compromised_securityhub_member" {
  provider    = aws.member
  name        = "iam-key-compromised-securityhub-detection"
  description = "Detect Security Hub compromised credentials findings"

  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Types       = ["TTPs/CompromisedCredentials"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "securityhub_member_to_mgmt_bus" {
  provider = aws.member
  rule     = aws_cloudwatch_event_rule.iam_key_compromised_securityhub_member.name

  arn      = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
  role_arn = aws_iam_role.member_eventbridge_put_events.arn
}


###############################################################################
# Management account rule:
# Detect Access Analyzer findings on the org bus
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_role_overpermissive_mgmt" {
  name           = "iam-role-overpermissive-on-org-bus"
  description    = "Match Access Analyzer external access findings for IAM roles"
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  event_pattern = jsonencode({
    source        = ["aws.access-analyzer"]
    "detail-type" = ["Access Analyzer Finding"]
    detail = {
      findingType  = ["ExternalAccess"]
      resourceType = ["AWS::IAM::Role"]
      status       = ["ACTIVE"]
    }
  })
}

resource "aws_cloudwatch_event_target" "org_bus_access_analyzer_to_sfn" {
  rule           = aws_cloudwatch_event_rule.iam_role_overpermissive_mgmt.name
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  arn      = aws_sfn_state_machine.security_auto_remediator.arn
  role_arn = aws_iam_role.eventbridge_start_sfn_mgmt.arn
}

###############################################################################
# Member account rule:
# Detect Access Analyzer external access findings for IAM roles
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_role_overpermissive_member" {
  provider    = aws.member
  name        = "iam-role-overpermissive-detection"
  description = "Detect Access Analyzer external access findings for IAM roles"

  event_pattern = jsonencode({
    source        = ["aws.access-analyzer"]
    "detail-type" = ["Access Analyzer Finding"]
    detail = {
      findingType  = ["ExternalAccess"]
      resourceType = ["AWS::IAM::Role"]
      status       = ["ACTIVE"]
    }
  })
}

resource "aws_cloudwatch_event_target" "access_analyzer_member_to_mgmt_bus" {
  provider = aws.member
  rule     = aws_cloudwatch_event_rule.iam_role_overpermissive_member.name

  arn      = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
  role_arn = aws_iam_role.member_eventbridge_put_events.arn
}


###############################################################################
# Management account rule:
# Detect IAM policy wildcard changes on the org bus
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_policy_wildcard_mgmt" {
  name           = "iam-policy-wildcard-on-org-bus"
  description    = "Match IAM role policy updates that include wildcard permissions"
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  event_pattern = jsonencode({
    source      = ["aws.iam"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      eventName   = ["PutRolePolicy", "UpdateAssumeRolePolicy"]
    }
  })
}

resource "aws_cloudwatch_event_target" "org_bus_iam_policy_wildcard_to_sfn" {
  rule           = aws_cloudwatch_event_rule.iam_policy_wildcard_mgmt.name
  event_bus_name = aws_cloudwatch_event_bus.org_security_events.name

  arn      = aws_sfn_state_machine.security_auto_remediator.arn
  role_arn = aws_iam_role.eventbridge_start_sfn_mgmt.arn
}

###############################################################################
# Member account rule:
# Detect IAM policy wildcard changes
###############################################################################

resource "aws_cloudwatch_event_rule" "iam_policy_wildcard_member" {
  provider    = aws.member
  name        = "iam-policy-wildcard-detection"
  description = "Detect IAM role policy updates that include wildcard permissions"

  event_pattern = jsonencode({
    source      = ["aws.iam"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      eventName   = ["PutRolePolicy", "UpdateAssumeRolePolicy"]
    }
  })
}

resource "aws_cloudwatch_event_target" "iam_policy_wildcard_member_to_mgmt_bus" {
  provider = aws.member
  rule     = aws_cloudwatch_event_rule.iam_policy_wildcard_member.name

  arn      = "arn:aws:events:us-east-1:${var.management_account_id}:event-bus/org-security-events"
  role_arn = aws_iam_role.member_eventbridge_put_events.arn
}
