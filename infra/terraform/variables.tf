variable "region" {
  description = "AWS region. GovCloud: us-gov-west-1 or us-gov-east-1."
  type        = string
  default     = "us-gov-west-1"
}

variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "govmcp"
}

variable "vpc_cidr" {
  description = "CIDR of the isolated VPC (no internet gateway, no NAT)."
  type        = string
  default     = "10.40.0.0/16"
}

variable "az_count" {
  description = "Number of availability zones."
  type        = number
  default     = 2
}

variable "api_domain_name" {
  description = "Custom domain for the API Gateway mTLS endpoint (the default execute-api endpoint is disabled)."
  type        = string
}

variable "api_certificate_arn" {
  description = "ACM certificate (in this region) for api_domain_name, presented to clients by API Gateway."
  type        = string
}

variable "container_image" {
  description = "Image URI in the ECR repository created here, pinned by digest (repo@sha256:...)."
  type        = string
}

variable "desired_count" {
  description = "Number of ECS tasks."
  type        = number
  default     = 2
}

variable "app_log_retention_days" {
  description = "Retention for application logs (which also carry the mirrored audit records)."
  type        = number
  default     = 400
}

variable "audit_archive_retention_days" {
  description = "S3 Object Lock retention for archived audit records."
  type        = number
  default     = 2555 # ~7 years
}

variable "audit_object_lock_mode" {
  description = "GOVERNANCE (privileged users can shorten) or COMPLIANCE (nobody can, including root)."
  type        = string
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.audit_object_lock_mode)
    error_message = "audit_object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "api_throttle_rate" {
  description = "Steady-state requests per second allowed by API Gateway."
  type        = number
  default     = 20
}

variable "api_throttle_burst" {
  description = "Burst requests allowed by API Gateway."
  type        = number
  default     = 50
}

variable "alarm_email" {
  description = "Optional email subscribed to security alarms (confirm the subscription by email)."
  type        = string
  default     = ""
}
