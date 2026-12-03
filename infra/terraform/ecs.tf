# ECS Fargate service behind an internal ALB. Tasks run in the app subnets with no public
# IP, a read-only root filesystem and a non-root user; their only egress is to VPC endpoints.

resource "aws_ecr_repository" "mcp" {
  name                 = "${var.name}/mcp-server"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.main.arn
  }
}

resource "aws_ecs_cluster" "main" {
  name = var.name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# Secret values are written out-of-band (enrollment job / operator), never through Terraform,
# so they do not land in state.
resource "aws_secretsmanager_secret" "audit_hmac_key" {
  name_prefix = "${var.name}/audit-hmac-key-"
  kms_key_id  = aws_kms_key.main.arn
}

resource "aws_secretsmanager_secret" "task_tls" {
  name_prefix = "${var.name}/task-tls-"
  description = "JSON {cert_pem, key_pem}: server certificate for the ALB -> task TLS hop, issued by the private CA"
  kms_key_id  = aws_kms_key.main.arn
}

# --- IAM ----------------------------------------------------------------------------------------
data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

data "aws_iam_policy_document" "execution" {
  statement {
    sid       = "PullImage"
    actions   = ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]
    resources = [aws_ecr_repository.mcp.arn]
  }
  statement {
    sid       = "EcrAuth"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # not resource-scopable
  }
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }
  statement {
    sid       = "ReadSecrets"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.audit_hmac_key.arn, aws_secretsmanager_secret.task_tls.arn]
  }
  statement {
    sid       = "DecryptWithProjectKey"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.main.arn]
  }
}

resource "aws_iam_role_policy" "execution" {
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}

# The application itself calls no AWS APIs, so its task role has no permissions at all.
resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

# --- task definition and service ------------------------------------------------------------------
resource "aws_ecs_task_definition" "mcp" {
  family                   = "${var.name}-mcp-server"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode([{
    name                   = "mcp-server"
    image                  = var.container_image
    essential              = true
    readonlyRootFilesystem = true
    user                   = "10001"
    portMappings           = [{ containerPort = local.container_port, protocol = "tcp" }]
    linuxParameters = {
      initProcessEnabled = true
      capabilities       = { drop = ["ALL"] }
    }
    mountPoints = [{ sourceVolume = "tmp", containerPath = "/tmp" }, { sourceVolume = "audit", containerPath = "/app/logs" }]
    environment = [
      { name = "HOST", value = "0.0.0.0" },
      { name = "PORT", value = tostring(local.container_port) },
      { name = "IDENTITY_SOURCE", value = "gateway" },
      { name = "TLS_CLIENT_AUTH", value = "none" },
      { name = "TRUSTED_PROXY_CIDRS", value = join(",", local.ingress_cidrs) },
      { name = "ALLOWED_HOSTS", value = "${local.internal_host}:*,${var.api_domain_name}:*,${var.api_domain_name}" },
      { name = "ZERO_EGRESS", value = "1" },
      { name = "AUDIT_STDOUT", value = "1" },
      { name = "LOG_JSON", value = "1" },
    ]
    secrets = [
      { name = "AUDIT_HMAC_KEY", valueFrom = aws_secretsmanager_secret.audit_hmac_key.arn },
      { name = "TLS_CERT_PEM", valueFrom = "${aws_secretsmanager_secret.task_tls.arn}:cert_pem::" },
      { name = "TLS_KEY_PEM", valueFrom = "${aws_secretsmanager_secret.task_tls.arn}:key_pem::" },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.app.name
        "awslogs-region"        = local.region
        "awslogs-stream-prefix" = "mcp"
        "mode"                  = "non-blocking"
        "max-buffer-size"       = "4m"
      }
    }
  }])

  volume {
    name = "tmp"
  }

  volume {
    name = "audit" # local hash-chained JSONL; the durable copy is CloudWatch -> S3 Object Lock
  }
}

resource "aws_lb" "internal" {
  name                       = "${var.name}-internal"
  internal                   = true
  load_balancer_type         = "application"
  subnets                    = aws_subnet.ingress[*].id
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = true
}

resource "aws_lb_target_group" "mcp" {
  name        = "${var.name}-mcp"
  port        = local.container_port
  protocol    = "HTTPS"
  target_type = "ip"
  vpc_id      = aws_vpc.main.id

  health_check {
    protocol = "HTTPS"
    path     = "/healthz"
    matcher  = "200"
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.internal.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
  certificate_arn   = aws_acm_certificate.internal_alb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.mcp.arn
  }
}

resource "aws_ecs_service" "mcp" {
  name            = "mcp-server"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.mcp.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = aws_subnet.app[*].id
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.mcp.arn
    container_name   = "mcp-server"
    container_port   = local.container_port
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  depends_on = [aws_lb_listener.https, aws_vpc_endpoint.interface]
}
