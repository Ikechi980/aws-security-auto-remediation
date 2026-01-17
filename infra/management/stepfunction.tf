resource "aws_sfn_state_machine" "security_auto_remediator" {
  name     = "SecurityAutoRemediator"
  role_arn = aws_iam_role.sfn_role.arn

  definition = jsonencode({
    Comment = "AWS Security Auto Remediator - SG Open to World + S3 BPA Disabled + IAM Access Key Compromised + IAM Role Overpermissive"
    StartAt = "NormalizeEvent"
    States = {

      NormalizeEvent = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.normalize_event.arn
          "Payload.$"  = "$"
        }
        ResultPath = "$.normalize"
        Next       = "CheckMatch"
      }

      CheckMatch = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "SG_OPEN_WORLD"
            Next         = "BuildDetectedNotification"
          },
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "S3_BPA_DISABLED"
            Next         = "BuildDetectedNotification"
          },
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "IAM_ACCESS_KEY_COMPROMISED"
            Next         = "BuildDetectedNotification"
          },
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "IAM_ROLE_OVERPERMISSIVE"
            Next         = "BuildDetectedNotification"
          }
        ]
        Default = "EndNoMatch"
      }

      BuildDetectedNotification = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.format_notification.arn
          Payload = {
            stage = "DETECTED"
            "context.$" = "$"
          }
        }
        ResultPath = "$.notification"
        Next       = "NotifyDetected"
      }

      NotifyDetected = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn = aws_sns_topic.security_notifications.arn
          "Message.$" = "$.notification.Payload.message"
          Subject  = "Security control violation detected"
        }
        ResultPath = "$.snsDetected"
        Next = "LookupPolicy"
      }

      EndNoMatch = {
        Type = "Succeed"
      }

      LookupPolicy = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.lookup_policy.arn
          "Payload.$"  = "$"
        }
        ResultPath = "$.policy"
        Next       = "DecideMode"
      }

      DecideMode = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.policy.Payload.mode"
            StringEquals = "ENFORCE"
            Next         = "EnforceDispatch"
          },
          {
            Variable     = "$.policy.Payload.mode"
            StringEquals = "APPROVAL_REQUIRED"
            Next         = "ApprovalWait"
          }
        ]
        Default = "ApprovalWait"
      }

      # ---------- PROD APPROVAL ----------
      ApprovalWait = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.dry_run_sg.arn
          Payload = {
            "action"    = "APPROVAL_REQUIRED"
            "context.$" = "$"
          }
        }
        ResultPath = "$.dryRun"
        Next = "BuildOutcomeApprovalNotification"
      }

      BuildOutcomeApprovalNotification = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.format_notification.arn
          Payload = {
            stage = "OUTCOME"
            status = "APPROVAL_REQUIRED"
            "context.$" = "$"
          }
        }
        ResultPath = "$.notification"
        Next       = "NotifyOutcomeApproval"
      }

      NotifyOutcomeApproval = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn = aws_sns_topic.security_notifications.arn
          "Message.$" = "$.notification.Payload.message"
          Subject  = "Security control requires approval"
        }
        ResultPath = "$.snsOutcome"
        Next = "ApprovalPending"
      }

      ApprovalPending = {
        Type = "Succeed"
      }

      # ---------- DISPATCH BASED ON CONTROL ----------
      EnforceDispatch = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "SG_OPEN_WORLD"
            Next         = "EnforceSG"
          },
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "S3_BPA_DISABLED"
            Next         = "EnforceS3"
          },
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "IAM_ACCESS_KEY_COMPROMISED"
            Next         = "EnforceIAMAccessKey"
          },
          {
            Variable     = "$.normalize.Payload.controlId"
            StringEquals = "IAM_ROLE_OVERPERMISSIVE"
            Next         = "EnforceIAMRole"
          }
        ]
        Default = "EndNoMatch"
      }

      # ---------- SG REMEDIATION ----------
      EnforceSG = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.remediate_sg.arn
          "Payload.$"  = "$"
        }
        ResultPath = "$.remediation"
        Next       = "BuildOutcomeEnforcedNotification"
      }

      # ---------- S3 BPA REMEDIATION ----------
      EnforceS3 = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.remediate_s3_bpa.arn
          "Payload.$"  = "$"
        }
        ResultPath = "$.remediation"
        Next       = "BuildOutcomeEnforcedNotification"
      }

      # ---------- IAM ACCESS KEY REMEDIATION ----------
      EnforceIAMAccessKey = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.remediate_iam_access_key.arn
          "Payload.$"  = "$"
        }
        ResultPath = "$.remediation"
        Next       = "BuildOutcomeEnforcedNotification"
      }

      # ---------- IAM ROLE REMEDIATION ----------
      EnforceIAMRole = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.remediate_iam_role_overpermissive.arn
          "Payload.$"  = "$"
        }
        ResultPath = "$.remediation"
        Next       = "BuildOutcomeEnforcedNotification"
      }

      BuildOutcomeEnforcedNotification = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.format_notification.arn
          Payload = {
            stage = "OUTCOME"
            "context.$" = "$"
          }
        }
        ResultPath = "$.notification"
        Next       = "NotifyOutcomeEnforced"
      }

      NotifyOutcomeEnforced = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn = aws_sns_topic.security_notifications.arn
          "Message.$" = "$.notification.Payload.message"
          Subject  = "Security control remediation outcome"
        }
        ResultPath = "$.snsOutcome"
        End = true
      }
    }
  })

  tags = var.default_tags
}
