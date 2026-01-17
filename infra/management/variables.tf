variable "member_account_name" {
  description = "Name of the AWS member account"
  type        = string
}

variable "member_account_email" {
  description = "Unique email for the AWS member account"
  type        = string
}

variable "member_remediation_role_name" {
  type    = string
  default = "SecurityAutoRemediatorMemberRole"
}


variable "default_tags" {
  description = "Default tags applied to org resources"
  type        = map(string)
  default     = {}
}

variable "member_account_id" {
  type = string
}

variable "management_account_id" {
  type = string
}

variable "alert_email" {
  description = "Email endpoint for SNS security notifications"
  type        = string
}
