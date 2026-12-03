# CloudWatch: log groups (KMS-encrypted), metric filters over the JSON logs, security alarms,
# and an Object Lock archive for audit records.
#
# The app writes one JSON object per line. Audit records are mirrored to stdout under the
# "audit" key (AUDIT_STDOUT=1), e.g. {"msg":"audit","audit":{"decision":"deny",...},"trace_id":...}.

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.name}/mcp-server"
  retention_in_days = var.app_log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/${var.name}/api-gateway"
  retention_in_days = var.app_log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/${var.name}/vpc-flow"
  retention_in_days = var.app_log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

locals {
  metric_namespace = "GovMcp/Security"
  metric_filters = {
    AuthzDenied      = "{ $.audit.decision = \"deny\" }"
    EgressBlocked    = "{ $.audit.event = \"egress\" }"
    ToolErrors       = "{ $.audit.decision = \"error\" }"
    IdentityRejected = "{ $.msg = \"request without a verified client identity\" }"
    ToolCalls        = "{ $.audit.event = \"tool_call\" }"
  }
}

resource "aws_cloudwatch_log_metric_filter" "security" {
  for_each       = local.metric_filters
  name           = "${var.name}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = each.value

  metric_transformation {
    name          = each.key
    namespace     = local.metric_namespace
    value         = "1"
    default_value = "0"
  }
}

resource "aws_sns_topic" "security_alarms" {
  name              = "${var.name}-security-alarms"
  kms_master_key_id = aws_kms_key.main.arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alarm_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.security_alarms.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

# Any blocked egress attempt is an incident: something tried to leave the boundary.
resource "aws_cloudwatch_metric_alarm" "egress_blocked" {
  alarm_name          = "${var.name}-egress-blocked"
  alarm_description   = "The in-process zero-egress guard blocked an outbound connection, DNS lookup or subprocess."
  namespace           = local.metric_namespace
  metric_name         = "EgressBlocked"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alarms.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.security]
}

# A burst of denials means a misconfigured agent or someone mapping permissions.
resource "aws_cloudwatch_metric_alarm" "authz_denials" {
  alarm_name          = "${var.name}-authz-denials"
  alarm_description   = "More than 10 tool calls denied by policy in 5 minutes."
  namespace           = local.metric_namespace
  metric_name         = "AuthzDenied"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 10
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alarms.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.security]
}

resource "aws_cloudwatch_metric_alarm" "identity_rejected" {
  alarm_name          = "${var.name}-identity-rejected"
  alarm_description   = "Requests reached the app without a verified certificate identity (gateway bypass or misconfiguration)."
  namespace           = local.metric_namespace
  metric_name         = "IdentityRejected"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alarms.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.security]
}

# --- audit archive: CloudWatch Logs -> Firehose -> S3 with Object Lock ---------------------------
resource "aws_s3_bucket" "audit_archive" {
  bucket_prefix       = "${var.name}-audit-archive-"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    default_retention {
      mode = var.audit_object_lock_mode
      days = var.audit_archive_retention_days
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit_archive" {
  bucket                  = aws_s3_bucket.audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.main.arn
    }
    bucket_key_enabled = true
  }
}

data "aws_iam_policy_document" "firehose_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["firehose.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "firehose" {
  name               = "${var.name}-audit-firehose"
  assume_role_policy = data.aws_iam_policy_document.firehose_assume.json
}

data "aws_iam_policy_document" "firehose" {
  statement {
    actions   = ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket", "s3:AbortMultipartUpload"]
    resources = [aws_s3_bucket.audit_archive.arn, "${aws_s3_bucket.audit_archive.arn}/*"]
  }
  statement {
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.main.arn]
  }
}

resource "aws_iam_role_policy" "firehose" {
  role   = aws_iam_role.firehose.id
  policy = data.aws_iam_policy_document.firehose.json
}

resource "aws_kinesis_firehose_delivery_stream" "audit" {
  name        = "${var.name}-audit-archive"
  destination = "extended_s3"

  server_side_encryption {
    enabled  = true
    key_type = "CUSTOMER_MANAGED_CMK"
    key_arn  = aws_kms_key.main.arn
  }

  extended_s3_configuration {
    role_arn            = aws_iam_role.firehose.arn
    bucket_arn          = aws_s3_bucket.audit_archive.arn
    prefix              = "audit/!{timestamp:yyyy/MM/dd}/"
    error_output_prefix = "errors/!{firehose:error-output-type}/!{timestamp:yyyy/MM/dd}/"
    buffering_interval  = 300
    compression_format  = "GZIP"
    kms_key_arn         = aws_kms_key.main.arn
  }
}

data "aws_iam_policy_document" "logs_to_firehose_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "logs_to_firehose" {
  name               = "${var.name}-logs-to-firehose"
  assume_role_policy = data.aws_iam_policy_document.logs_to_firehose_assume.json
}

data "aws_iam_policy_document" "logs_to_firehose" {
  statement {
    actions   = ["firehose:PutRecord", "firehose:PutRecordBatch"]
    resources = [aws_kinesis_firehose_delivery_stream.audit.arn]
  }
}

resource "aws_iam_role_policy" "logs_to_firehose" {
  role   = aws_iam_role.logs_to_firehose.id
  policy = data.aws_iam_policy_document.logs_to_firehose.json
}

# Only audit records (not access logs) are archived.
resource "aws_cloudwatch_log_subscription_filter" "audit" {
  name            = "${var.name}-audit-archive"
  log_group_name  = aws_cloudwatch_log_group.app.name
  filter_pattern  = "{ $.msg = \"audit\" }"
  destination_arn = aws_kinesis_firehose_delivery_stream.audit.arn
  role_arn        = aws_iam_role.logs_to_firehose.arn
}
