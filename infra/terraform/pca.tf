# Workload identity: a private root CA in AWS Private CA issues every client certificate
# (agents) and the internal ALB certificate. The root certificate is the API Gateway mTLS
# trust store. Client certificates carry CN=<agent> and a SPIFFE URI SAN, matching
# config/policy.yaml; issue them short-lived (days) from an enrollment job via the PCA API.

resource "aws_acmpca_certificate_authority" "workloads" {
  type                            = "ROOT"
  usage_mode                      = "GENERAL_PURPOSE"
  permanent_deletion_time_in_days = 7

  certificate_authority_configuration {
    key_algorithm     = "EC_prime256v1"
    signing_algorithm = "SHA256WITHECDSA"

    subject {
      common_name  = "${var.name} workload root CA"
      organization = "govcloud-mcp-agent"
    }
  }

  revocation_configuration {
    ocsp_configuration {
      enabled = true # revocation without publishing CRLs to a bucket
    }
  }
}

resource "aws_acmpca_certificate" "root" {
  certificate_authority_arn   = aws_acmpca_certificate_authority.workloads.arn
  certificate_signing_request = aws_acmpca_certificate_authority.workloads.certificate_signing_request
  signing_algorithm           = "SHA256WITHECDSA"
  template_arn                = "arn:${local.partition}:acm-pca:::template/RootCACertificate/V1"

  validity {
    type  = "YEARS"
    value = 5
  }
}

resource "aws_acmpca_certificate_authority_certificate" "root" {
  certificate_authority_arn = aws_acmpca_certificate_authority.workloads.arn
  certificate               = aws_acmpca_certificate.root.certificate
  certificate_chain         = aws_acmpca_certificate.root.certificate_chain
}

# Private certificate for the internal ALB, issued and renewed by ACM from the private CA.
resource "aws_acm_certificate" "internal_alb" {
  domain_name               = local.internal_host
  certificate_authority_arn = aws_acmpca_certificate_authority.workloads.arn

  depends_on = [aws_acmpca_certificate_authority_certificate.root]

  lifecycle {
    create_before_destroy = true
  }
}

# --- mTLS trust store for API Gateway (S3, versioned, encrypted, private) ---------------------
resource "aws_s3_bucket" "truststore" {
  bucket_prefix = "${var.name}-truststore-"
}

resource "aws_s3_bucket_versioning" "truststore" {
  bucket = aws_s3_bucket.truststore.id
  versioning_configuration {
    status = "Enabled" # API Gateway pins a trust store version; rotation = new version
  }
}

resource "aws_s3_bucket_public_access_block" "truststore" {
  bucket                  = aws_s3_bucket.truststore.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "truststore" {
  bucket = aws_s3_bucket.truststore.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # API Gateway reads the trust store; SSE-S3 avoids a KMS grant
    }
  }
}

resource "aws_s3_object" "truststore" {
  bucket       = aws_s3_bucket.truststore.id
  key          = "truststore.pem"
  content      = aws_acmpca_certificate.root.certificate
  content_type = "application/x-pem-file"

  depends_on = [aws_s3_bucket_versioning.truststore]
}
