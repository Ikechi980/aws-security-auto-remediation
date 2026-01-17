resource "aws_sns_topic" "security_notifications" {
  name = "security-auto-remediator-notifications"
  tags = var.default_tags
}

resource "aws_sns_topic_subscription" "security_notifications_email" {
  topic_arn = aws_sns_topic.security_notifications.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
