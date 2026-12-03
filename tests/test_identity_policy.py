"""Certificate-derived identity and the least-privilege policy."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_server.identity import ClientIdentity, GatewayHeaderIdentityResolver, TlsIdentityResolver
from mcp_server.policy import DenyReason, Policy
from tests.conftest import ROOT


@pytest.fixture(scope="module")
def policy() -> Policy:
    return Policy.load(ROOT / "config" / "policy.yaml")


def _identity(cert_dir: Path, name: str) -> ClientIdentity:
    return ClientIdentity.from_pem((cert_dir / f"{name}.crt").read_text())


def test_identity_is_read_from_certificate(cert_dir):
    ident = _identity(cert_dir, "research-agent")
    assert ident.common_name == "research-agent"
    assert ident.uri_sans == ("spiffe://govcloud-mcp.local/agent/research-agent",)
    assert len(ident.fingerprint_sha256) == 64 and ident.source == "tls"


def test_tls_resolver_reads_asgi_tls_extension(cert_dir):
    pem = (cert_dir / "auditor.crt").read_text()
    ident = TlsIdentityResolver().resolve({"extensions": {"tls": {"client_cert_chain": [pem]}}})
    assert ident is not None and ident.common_name == "auditor"
    assert TlsIdentityResolver().resolve({"extensions": {}}) is None
    assert TlsIdentityResolver().resolve({"extensions": {"tls": {"client_cert_chain": ["garbage"]}}}) is None


def test_least_privilege_grants(policy, cert_dir):
    research, readonly, auditor = (_identity(cert_dir, n) for n in ("research-agent", "readonly-agent", "auditor"))
    assert policy.authorize(research, "rag_answer")
    assert policy.authorize(readonly, "search_docs")
    assert policy.authorize(readonly, "rag_answer").reason == DenyReason.TOOL_NOT_GRANTED
    assert policy.authorize(research, "audit_status").reason == DenyReason.TOOL_NOT_GRANTED
    assert policy.allowed_tools(auditor) == {"audit_status"}


def test_unenrolled_certificate_gets_nothing(policy, cert_dir):
    stranger = _identity(cert_dir, "unenrolled-agent")
    decision = policy.authorize(stranger, "search_docs")
    assert not decision and decision.reason == DenyReason.UNKNOWN_PRINCIPAL
    assert policy.allowed_tools(stranger) == frozenset()


def test_undeclared_tool_is_denied_even_if_named(policy, cert_dir):
    assert policy.authorize(_identity(cert_dir, "research-agent"), "delete_everything").reason == DenyReason.UNKNOWN_TOOL


def test_uri_san_must_match_when_policy_pins_it(policy):
    spoof = ClientIdentity(common_name="research-agent", subject="CN=research-agent", uri_sans=("spiffe://evil/agent/research-agent",))
    assert policy.authorize(spoof, "search_docs").reason == DenyReason.URI_SAN_MISMATCH


def test_no_identity_is_denied(policy):
    assert policy.authorize(None, "search_docs").reason == DenyReason.NO_IDENTITY


def test_metrics_capability(policy, cert_dir):
    assert policy.has_capability(_identity(cert_dir, "monitor"), "metrics")
    assert not policy.has_capability(_identity(cert_dir, "research-agent"), "metrics")


def test_policy_rejects_grants_of_undeclared_tools(tmp_path):
    bad = tmp_path / "policy.yaml"
    bad.write_text("version: 2\ntools: {search_docs: {}}\nprincipals:\n  a: {match: {common_name: a}, tools: [shell_exec]}\n")
    with pytest.raises(ValueError, match="undeclared"):
        Policy.load(bad)


def test_gateway_header_is_trusted_only_from_the_proxy_network():
    resolver = GatewayHeaderIdentityResolver("x-client-cert-subject", ["10.0.0.0/16"])
    headers = [(b"x-client-cert-subject", b"CN=auditor,O=govcloud-mcp-agent")]
    from_gateway = resolver.resolve({"client": ("10.0.3.7", 5555), "headers": headers})
    assert from_gateway is not None and from_gateway.common_name == "auditor" and from_gateway.source == "gateway"
    assert resolver.resolve({"client": ("192.0.2.1", 5555), "headers": headers}) is None  # direct caller forging the header
    assert resolver.resolve({"client": ("10.0.3.7", 5555), "headers": []}) is None
    with pytest.raises(ValueError):
        GatewayHeaderIdentityResolver("x-client-cert-subject", [])
