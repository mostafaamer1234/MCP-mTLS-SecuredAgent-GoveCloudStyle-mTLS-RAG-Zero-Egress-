# API Gateway HTTP API with mutual TLS on a custom domain. The execute-api endpoint is
# disabled so the mTLS domain is the only way in. API Gateway verifies the client chain
# against the trust store, then overwrites identity headers with the verified values.

resource "aws_apigatewayv2_api" "mcp" {
  name                         = "${var.name}-mcp"
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = true
}

resource "aws_apigatewayv2_domain_name" "mcp" {
  domain_name = var.api_domain_name

  domain_name_configuration {
    certificate_arn = var.api_certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }

  mutual_tls_authentication {
    truststore_uri     = "s3://${aws_s3_bucket.truststore.id}/${aws_s3_object.truststore.key}"
    truststore_version = aws_s3_object.truststore.version_id
  }
}

resource "aws_apigatewayv2_vpc_link" "mcp" {
  name               = "${var.name}-mcp"
  subnet_ids         = aws_subnet.ingress[*].id
  security_group_ids = [aws_security_group.vpc_link.id]
}

resource "aws_apigatewayv2_integration" "mcp" {
  api_id             = aws_apigatewayv2_api.mcp.id
  integration_type   = "HTTP_PROXY"
  integration_method = "ANY"
  connection_type    = "VPC_LINK"
  connection_id      = aws_apigatewayv2_vpc_link.mcp.id
  integration_uri    = aws_lb_listener.https.arn

  tls_config {
    server_name_to_verify = local.internal_host
  }

  # "overwrite:" replaces anything the caller sent, so these headers cannot be forged
  # through the gateway; the app accepts them only from the ingress subnets.
  request_parameters = {
    "overwrite:header.x-client-cert-subject" = "$context.identity.clientCert.subjectDN"
    "overwrite:header.x-client-cert-serial"  = "$context.identity.clientCert.serialNumber"
  }
}

resource "aws_apigatewayv2_route" "mcp" {
  api_id    = aws_apigatewayv2_api.mcp.id
  route_key = "ANY /{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.mcp.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.mcp.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_rate_limit  = var.api_throttle_rate
    throttling_burst_limit = var.api_throttle_burst
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api.arn
    format = jsonencode({
      requestId    = "$context.requestId"
      ip           = "$context.identity.sourceIp"
      routeKey     = "$context.routeKey"
      status       = "$context.status"
      latencyMs    = "$context.responseLatency"
      certSubject  = "$context.identity.clientCert.subjectDN"
      certSerial   = "$context.identity.clientCert.serialNumber"
      certNotAfter = "$context.identity.clientCert.validity.notAfter"
      error        = "$context.error.message"
    })
  }
}

resource "aws_apigatewayv2_api_mapping" "mcp" {
  api_id      = aws_apigatewayv2_api.mcp.id
  domain_name = aws_apigatewayv2_domain_name.mcp.id
  stage       = aws_apigatewayv2_stage.default.id
}
