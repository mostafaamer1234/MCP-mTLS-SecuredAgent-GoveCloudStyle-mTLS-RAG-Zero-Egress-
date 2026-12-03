# GovCloud-style deployment of the MCP tool server.
#
#   client (cert from ACM Private CA)
#     -> API Gateway HTTP API, custom domain with mutual TLS (trust store in S3), throttling
#     -> VPC link -> internal ALB (TLS, private-CA certificate) in "ingress" subnets
#     -> ECS Fargate tasks in "app" subnets, read-only root FS, non-root
#     -> AWS services only through VPC endpoints. No internet gateway, no NAT gateway.
#
# API Gateway overwrites x-client-cert-subject / x-client-cert-serial with the verified
# certificate's values; the app trusts those headers only from the ingress subnets.
# Logs (including every audit record) go to CloudWatch Logs; metric filters + alarms flag
# denials and egress blocks; a subscription ships audit records to S3 with Object Lock.
#
# CI runs terraform fmt -check and validate (no backend, no credentials); tests/test_infra.py
# checks the security invariants. This stack has never been planned or applied.

data "aws_partition" "current" {}
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name
  account_id = data.aws_caller_identity.current.account_id
  azs        = slice(data.aws_availability_zones.available.names, 0, var.az_count)

  # /16 -> ingress subnets 10.40.0.0/24.., app subnets 10.40.16.0/24..
  ingress_cidrs = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, 8, i)]
  app_cidrs     = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, 8, 16 + i)]

  internal_host  = "mcp.${var.name}.internal"
  container_port = 8443

  tags = {
    Project    = "govcloud-mcp-agent"
    ManagedBy  = "terraform"
    DataEgress = "none"
  }
}
