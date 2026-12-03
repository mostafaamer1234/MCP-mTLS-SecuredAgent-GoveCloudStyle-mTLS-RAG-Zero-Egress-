"""Policy-as-code checks on the Terraform, so the GovCloud mapping cannot quietly drift.

These parse the HCL (no AWS calls, nothing is planned or applied) and assert the security
invariants the README claims: no route to the internet, mTLS-only API entry, private CA,
private tasks, encrypted logs with security alarms, and an immutable audit archive.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.conftest import ROOT

hcl2 = pytest.importorskip("hcl2")
TF_DIR = ROOT / "infra" / "terraform"


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items() if k not in ("__is_block__", "__comments__")}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


@pytest.fixture(scope="module")
def resources() -> dict[str, dict[str, Any]]:
    """{resource_type: {name: body}} across every .tf file."""
    out: dict[str, dict[str, Any]] = {}
    for path in sorted(TF_DIR.glob("*.tf")):
        with path.open() as fh:
            doc = _clean(hcl2.load(fh))
        for block in doc.get("resource", []):
            for rtype, named in block.items():
                out.setdefault(rtype, {}).update(named)
    return out


def _one(resources: dict[str, dict[str, Any]], rtype: str) -> dict[str, Any]:
    assert rtype in resources, f"missing {rtype}"
    return next(iter(resources[rtype].values()))


def _block(body: dict[str, Any], name: str) -> dict[str, Any]:
    value = body[name]
    return value[0] if isinstance(value, list) else value


def test_no_path_to_the_internet(resources):
    for forbidden in ("aws_internet_gateway", "aws_nat_gateway", "aws_egress_only_internet_gateway", "aws_eip"):
        assert forbidden not in resources, f"{forbidden} would give the VPC a route out"
    assert "route" not in _one(resources, "aws_route_table")
    assert all(s.get("map_public_ip_on_launch") is False for s in resources["aws_subnet"].values())


def test_aws_services_are_reached_through_vpc_endpoints(resources):
    endpoints = resources["aws_vpc_endpoint"]
    assert endpoints["interface"]["private_dns_enabled"] is True
    assert endpoints["s3"]["vpc_endpoint_type"] == "Gateway"
    text = (TF_DIR / "endpoints.tf").read_text()
    for svc in ("ecr.api", "ecr.dkr", "logs", "kms", "secretsmanager", "sts"):
        assert f'"{svc}"' in text


def test_task_egress_only_to_endpoints(resources):
    egress = [r for r in resources["aws_vpc_security_group_egress_rule"].values() if "aws_security_group.tasks" in r["security_group_id"]]
    assert egress and all("cidr_ipv4" not in r for r in egress)  # SG references / prefix lists only, never 0.0.0.0/0


def test_api_gateway_requires_mutual_tls_only(resources):
    api = _one(resources, "aws_apigatewayv2_api")
    assert api["disable_execute_api_endpoint"] is True  # no non-mTLS side door
    domain = _one(resources, "aws_apigatewayv2_domain_name")
    mtls = _block(domain, "mutual_tls_authentication")
    assert mtls["truststore_uri"].startswith("s3://") and "version_id" in mtls["truststore_version"]
    assert _block(domain, "domain_name_configuration")["security_policy"] == "TLS_1_2"
    integration = _one(resources, "aws_apigatewayv2_integration")
    params = integration["request_parameters"]
    assert params["overwrite:header.x-client-cert-subject"] == "$context.identity.clientCert.subjectDN"
    stage = _one(resources, "aws_apigatewayv2_stage")
    assert _block(stage, "default_route_settings")["throttling_rate_limit"]


def test_private_ca_issues_identities_and_the_trust_store(resources):
    ca = _one(resources, "aws_acmpca_certificate_authority")
    assert ca["type"] == "ROOT"
    assert _block(_block(ca, "revocation_configuration"), "ocsp_configuration")["enabled"] is True
    assert "aws_acmpca_certificate.root.certificate" in resources["aws_s3_object"]["truststore"]["content"]
    assert "aws_acmpca_certificate_authority" in resources["aws_acm_certificate"]["internal_alb"]["certificate_authority_arn"]


def test_tasks_are_private_read_only_and_non_root(resources):
    service = _one(resources, "aws_ecs_service")
    assert _block(service, "network_configuration")["assign_public_ip"] is False
    defs = (TF_DIR / "ecs.tf").read_text()
    assert "readonlyRootFilesystem = true" in defs and 'user                   = "10001"' in defs
    assert '"IDENTITY_SOURCE", value = "gateway"' in defs and '"ZERO_EGRESS", value = "1"' in defs
    assert _one(resources, "aws_lb")["internal"] is True
    assert _one(resources, "aws_ecr_repository")["image_tag_mutability"] == "IMMUTABLE"


def test_logs_are_encrypted_and_security_signals_alarm(resources):
    for name, group in resources["aws_cloudwatch_log_group"].items():
        assert "aws_kms_key.main" in group["kms_key_id"], name
    filters = (TF_DIR / "observability.tf").read_text()
    for metric in ("AuthzDenied", "EgressBlocked", "IdentityRejected"):
        assert metric in filters
    alarms = resources["aws_cloudwatch_metric_alarm"]
    assert {"egress_blocked", "authz_denials", "identity_rejected"} <= set(alarms)
    assert "aws_flow_log" in resources


def test_audit_archive_is_write_once(resources):
    bucket = resources["aws_s3_bucket"]["audit_archive"]
    assert bucket["object_lock_enabled"] is True
    lock = _block(resources["aws_s3_bucket_object_lock_configuration"]["audit_archive"], "rule")
    assert _block(lock, "default_retention")["days"]
    pattern = resources["aws_cloudwatch_log_subscription_filter"]["audit"]["filter_pattern"]
    assert pattern.replace("\\", "") == '{ $.msg = "audit" }'  # only audit records are archived
