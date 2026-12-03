output "api_endpoint" {
  description = "mTLS endpoint for agents (custom domain; point DNS at the regional target below)."
  value       = "https://${aws_apigatewayv2_domain_name.mcp.domain_name}/mcp"
}

output "api_regional_target" {
  description = "Regional domain name to alias the custom domain to."
  value       = aws_apigatewayv2_domain_name.mcp.domain_name_configuration[0].target_domain_name
}

output "private_ca_arn" {
  description = "Issue agent client certificates (CN=<agent>, URI SAN spiffe://...) from this CA."
  value       = aws_acmpca_certificate_authority.workloads.arn
}

output "ecr_repository_url" {
  value = aws_ecr_repository.mcp.repository_url
}

output "app_log_group" {
  value = aws_cloudwatch_log_group.app.name
}

output "audit_archive_bucket" {
  value = aws_s3_bucket.audit_archive.id
}

output "security_alarm_topic_arn" {
  value = aws_sns_topic.security_alarms.arn
}
