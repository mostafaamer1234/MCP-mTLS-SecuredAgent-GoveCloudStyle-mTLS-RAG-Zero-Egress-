"""End-to-end tests against the real FastAPI + MCP server over HTTPS with client certificates required.

No transport mocks: uvicorn terminates mutual TLS, the app derives identity from the
verified certificate, and the real MCP client talks Streamable HTTP.
"""

from __future__ import annotations

import json
import secrets
import ssl
from typing import Any

import httpx
import httpx2
import pytest
from mcp.shared.exceptions import MCPError

from agents.executor import StepStatus
from agents.orchestrator import Agent, build_planner, mtls_http_client
from agents.planner import FallbackPlanner, LLMPlanner
from llm_providers import FakeLLM, OllamaProvider
from mcp_server.audit import verify_chain
from mcp_server.tls import ClientCerts
from tests.conftest import mcp_session

pytestmark = pytest.mark.anyio
REJECTED = (httpx2.ConnectError, httpx2.ReadError, httpx2.RemoteProtocolError)  # TLS 1.3 may fail on first read
TOOLS_CALL = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "rag_answer", "arguments": {"query": "kms"}}}
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def certs(live: dict[str, Any], identity: str) -> ClientCerts:
    return ClientCerts.for_identity(live["cert_dir"], identity)


def audit_records(live: dict[str, Any]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in live["audit_path"].read_text().splitlines() if line.strip()]


# --- transport: who may connect at all -------------------------------------------------------
async def test_client_without_certificate_is_rejected_in_handshake(live_server):
    no_cert = ssl.create_default_context(cafile=str(live_server["cert_dir"] / "ca.crt"))  # trusts the server, presents nothing
    with pytest.raises(REJECTED):
        async with httpx2.AsyncClient(verify=no_cert) as http:
            await http.get(f"{live_server['base']}/healthz")


async def test_certificate_from_wrong_ca_is_rejected_even_with_a_valid_name(live_server):
    # rogue-agent's certificate says CN=research-agent, but it was signed by an untrusted CA.
    with pytest.raises(REJECTED):
        async with mtls_http_client(certs(live_server, "rogue-agent")) as http:
            await http.get(f"{live_server['base']}/healthz")


async def test_app_fails_closed_without_tls_identity(tmp_path):
    from mcp_server.app import create_app
    from mcp_server.settings import Settings

    app = create_app(Settings(audit_log=tmp_path / "a.jsonl", audit_fsync=False), install_egress_guard=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://localhost") as client:
        assert (await client.post("/mcp", json=TOOLS_CALL)).status_code == 401
        assert (await client.get("/whoami")).status_code == 401
        assert (await client.get("/healthz")).status_code == 200


# --- authorization by certificate identity ---------------------------------------------------
async def test_valid_cert_but_unauthorized_tool_gets_403_and_is_audited(live_server):
    trace_id = secrets.token_hex(16)
    async with mtls_http_client(certs(live_server, "readonly-agent"), trace_id=trace_id) as http:
        resp = await http.post(live_server["url"], json=TOOLS_CALL, headers=MCP_HEADERS)
    assert resp.status_code == 403
    body = resp.json()
    assert body["id"] == 7 and body["error"]["code"] == -32003
    assert "tool_not_granted" not in resp.text  # the reason stays in the audit log
    denial = [r for r in audit_records(live_server) if r["trace_id"] == trace_id]
    assert len(denial) == 1
    assert denial[0]["decision"] == "deny" and denial[0]["tool"] == "rag_answer"
    assert denial[0]["principal"] == "readonly-agent" and denial[0]["detail"] == "tool_not_granted"
    assert denial[0]["cert_fingerprint"] and denial[0]["args_digest_alg"] == "hmac-sha256"


async def test_unauthorized_tool_through_the_mcp_client_raises_forbidden(live_server):
    async with mcp_session(live_server, "readonly-agent") as client:
        assert not (await client.call_tool("search_docs", {"query": "audit log"})).is_error
        with pytest.raises(MCPError) as exc:
            await client.call_tool("rag_answer", {"query": "audit log"})
    assert exc.value.code == -32003


async def test_tool_discovery_is_filtered_per_identity(live_server):
    expected = {"research-agent": ["rag_answer", "search_docs"], "readonly-agent": ["search_docs"], "auditor": ["audit_status"], "unenrolled-agent": []}
    for identity, tools in expected.items():
        async with mcp_session(live_server, identity) as client:
            assert sorted(t.name for t in (await client.list_tools()).tools) == tools, identity


async def test_enrolled_ca_but_unknown_identity_is_denied(live_server):
    async with mtls_http_client(certs(live_server, "unenrolled-agent")) as http:
        resp = await http.post(live_server["url"], json=TOOLS_CALL | {"params": {"name": "search_docs", "arguments": {"query": "x"}}}, headers=MCP_HEADERS)
        who = (await http.get(f"{live_server['base']}/whoami")).json()
    assert resp.status_code == 403
    assert who["enrolled"] is False and who["reason"] == "unknown_principal" and who["tools"] == []


async def test_whoami_reports_the_certificate_identity(live_server):
    async with mtls_http_client(certs(live_server, "research-agent")) as http:
        who = (await http.get(f"{live_server['base']}/whoami")).json()
    assert who["common_name"] == "research-agent" and who["principal"] == "research-agent"
    assert who["uri_sans"] == ["spiffe://govcloud-mcp.local/agent/research-agent"]
    assert who["tools"] == ["rag_answer", "search_docs"] and who["source"] == "tls"


# --- the agent, end to end -------------------------------------------------------------------
async def test_agent_answers_with_verified_citations_and_one_trace(live_server):
    agent = Agent(live_server["url"], certs(live_server, "research-agent"), build_planner("keyword", None), identity="research-agent")
    run = await agent.run("How do workloads reach KMS without internet egress?")
    assert run.ok, run.outcomes
    assert [o.tool for o in run.outcomes] == ["search_docs", "rag_answer"]
    answer = run.outcomes[1].result
    assert answer["generator"] == "extractive" and answer["grounding"]["grounded"]
    assert all(c["chunk_id"] and c["checksum"] for c in answer["citations"])
    traced = [r for r in audit_records(live_server) if r["trace_id"] == run.trace_id]
    assert [(r["tool"], r["decision"]) for r in traced] == [("search_docs", "allow"), ("rag_answer", "allow")]
    assert all(r["latency_ms"] is not None for r in traced)


async def test_agent_with_llm_planner(live_server):
    plan = json.dumps({"steps": [{"id": "s1", "tool": "rag_answer", "arguments": {"query": "How are posted journal entries corrected?"}, "reason": "direct"}]})
    fake = FakeLLM([plan])
    agent = Agent(live_server["url"], certs(live_server, "research-agent"), FallbackPlanner(LLMPlanner(fake)), identity="research-agent")
    run = await agent.run("How are posted journal entries corrected?")
    assert run.ok and run.plan.planner == "llm"
    assert "audit_status" not in fake.prompts[0]  # the LLM never sees tools this identity cannot call
    assert run.outcomes[0].result["citations"][0]["chunk_id"].startswith("ledger-controls/")


async def test_readonly_agent_only_plans_granted_tools(live_server):
    agent = Agent(live_server["url"], certs(live_server, "readonly-agent"), build_planner("keyword", None), identity="readonly-agent")
    run = await agent.run("How do workloads reach KMS?")
    assert run.ok and [o.tool for o in run.outcomes] == ["search_docs"]


async def test_llm_hallucinating_a_forbidden_tool_is_stopped_client_side(live_server):
    plan = json.dumps({"steps": [{"id": "s1", "tool": "audit_status", "arguments": {}}]})
    agent = Agent(live_server["url"], certs(live_server, "research-agent"), FallbackPlanner(LLMPlanner(FakeLLM([plan, plan]))))
    run = await agent.run("How do workloads reach KMS?")
    assert run.plan.planner == "keyword" and "not available" in run.plan.fallback_reason
    assert run.ok


async def test_auditor_verifies_the_chain(live_server):
    agent = Agent(live_server["url"], certs(live_server, "auditor"), build_planner("keyword", None), identity="auditor")
    run = await agent.run("check audit log status")
    assert run.ok and run.outcomes[0].tool == "audit_status"
    assert run.outcomes[0].result["chain_ok"] and run.outcomes[0].result["head_seq"] >= 1
    assert verify_chain(live_server["audit_path"]).ok


# --- zero egress inside the running server ---------------------------------------------------
async def test_outbound_call_from_a_tool_is_blocked_and_audited(live_server):
    services = live_server["services"]
    services.llm = OllamaProvider("http://203.0.113.10:11434", "llama3.2", timeout=2)  # not on the allowlist
    trace_id = secrets.token_hex(16)
    try:
        async with mcp_session(live_server, "research-agent", trace_id=trace_id) as client:
            result = await client.call_tool("rag_answer", {"query": "How do workloads reach KMS?"})
    finally:
        services.llm = None
    assert not result.is_error
    assert result.structured_content["generator"] == "extractive (llm unavailable)"
    blocked = [r for r in audit_records(live_server) if r["event"] == "egress" and r["trace_id"] == trace_id]
    assert blocked and blocked[0]["decision"] == "blocked" and "203.0.113.10" in blocked[0]["detail"]


# --- operations ------------------------------------------------------------------------------
async def test_metrics_require_the_metrics_capability(live_server):
    async with mtls_http_client(certs(live_server, "research-agent")) as http:
        assert (await http.get(f"{live_server['base']}/metrics")).status_code == 403
    async with mtls_http_client(certs(live_server, "monitor")) as http:
        resp = await http.get(f"{live_server['base']}/metrics")
    assert resp.status_code == 200
    assert 'mcp_tool_calls_total{decision="allow",tool="search_docs"}' in resp.text
    assert 'mcp_authz_denied_total{reason="tool_not_granted",tool="rag_answer"}' in resp.text


async def test_health_readiness_and_trace_header(live_server):
    async with mtls_http_client(certs(live_server, "monitor"), trace_id="ab" * 16) as http:
        health = await http.get(f"{live_server['base']}/healthz")
        ready = await http.get(f"{live_server['base']}/readyz")
    assert health.status_code == 200 and ready.status_code == 200 and ready.json()["audit_chain_ok"]
    assert health.headers["traceparent"].startswith("00-" + "ab" * 16)


async def test_dns_rebinding_host_header_is_rejected(live_server):
    async with mtls_http_client(certs(live_server, "research-agent")) as http:
        resp = await http.post(live_server["url"], json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=MCP_HEADERS | {"Host": "attacker.example"})
    assert resp.status_code in (400, 403, 421)


async def test_oversized_request_is_rejected(live_server):
    big = TOOLS_CALL | {"params": {"name": "search_docs", "arguments": {"query": "x" * 1_200_000}}}
    async with mtls_http_client(certs(live_server, "research-agent")) as http:
        resp = await http.post(live_server["url"], json=big, headers=MCP_HEADERS)
    assert resp.status_code == 413


def test_executor_status_enum_is_stable():
    assert StepStatus.DENIED.value == "denied"  # run logs and dashboards key on these strings
