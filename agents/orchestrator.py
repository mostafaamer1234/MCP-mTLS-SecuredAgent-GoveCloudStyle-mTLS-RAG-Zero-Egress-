"""Agent orchestrator: discover tools -> plan -> execute over mTLS -> verify.

    python -m agents.orchestrator "How do workloads reach KMS without internet egress?"
    python -m agents.orchestrator --identity readonly-agent "How do workloads reach KMS?"
    OLLAMA_URL=http://localhost:11434 python -m agents.orchestrator --planner llm "..."

One run = one trace id. The agent sends it as a W3C `traceparent` header on every request,
so the server's JSON logs and audit records for this run share the id printed here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import secrets
import sys

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pydantic import BaseModel

from llm_providers import LLMProvider, OllamaProvider
from mcp_server.tls import ClientCerts, client_ssl_context

from .executor import Executor, ExecutorConfig, StepOutcome
from .plan import Plan, ToolSpec
from .planner import FallbackPlanner, LLMPlanner, Planner, PlanningError

log = logging.getLogger("govmcp.agent")


class AgentRun(BaseModel):
    trace_id: str
    task: str
    identity: str
    tools_available: list[str]
    plan: Plan | None
    outcomes: list[StepOutcome]
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.outcomes) and all(o.ok for o in self.outcomes)


def mtls_http_client(certs: ClientCerts, *, trace_id: str | None = None, timeout: float = 30.0) -> httpx2.AsyncClient:
    headers = {"traceparent": f"00-{trace_id}-{secrets.token_hex(8)}-01"} if trace_id else {}
    return httpx2.AsyncClient(verify=client_ssl_context(certs), headers=headers, timeout=timeout)


class Agent:
    def __init__(self, url: str, certs: ClientCerts, planner: Planner, config: ExecutorConfig | None = None, identity: str = "?"):
        self.url = url
        self.certs = certs
        self.planner = planner
        self.config = config or ExecutorConfig()
        self.identity = identity

    async def run(self, task: str) -> AgentRun:
        trace_id = secrets.token_hex(16)
        async with mtls_http_client(self.certs, trace_id=trace_id, timeout=self.config.step_timeout_s) as http:
            async with Client(streamable_http_client(self.url, http_client=http)) as client:
                listed = await client.list_tools()
                catalog = {t.name: ToolSpec.from_mcp(t) for t in listed.tools}
                try:
                    plan = await self.planner.plan(task, catalog)
                except PlanningError as exc:
                    return AgentRun(
                        trace_id=trace_id, task=task, identity=self.identity, tools_available=sorted(catalog), plan=None, outcomes=[], error=str(exc)
                    )
                outcomes = await Executor(client, self.config).run(plan, catalog)
        return AgentRun(trace_id=trace_id, task=task, identity=self.identity, tools_available=sorted(catalog), plan=plan, outcomes=outcomes)


def build_planner(kind: str, provider: LLMProvider | None) -> Planner:
    if kind == "keyword" or provider is None:
        return FallbackPlanner(None)
    return FallbackPlanner(LLMPlanner(provider))


def _print_run(run: AgentRun) -> None:
    print(f"trace_id={run.trace_id} identity={run.identity} tools={run.tools_available}")
    if run.plan:
        note = f" (fallback: {run.plan.fallback_reason})" if run.plan.fallback_reason and run.plan.planner == "keyword" else ""
        print(f"plan by {run.plan.planner}{note}: " + " -> ".join(f"{s.id}:{s.tool}" for s in run.plan.steps))
    if run.error:
        print(f"ERROR: {run.error}")
    for o in run.outcomes:
        print(f"[{o.step_id} {o.tool}] {o.status.value.upper()} attempts={o.attempts} {o.latency_ms}ms: {o.detail}")
        if o.ok and o.tool == "rag_answer" and o.result:
            print(
                json.dumps(
                    {"answer": o.result["answer"], "generator": o.result["generator"], "citations": [c["chunk_id"] for c in o.result["citations"]]}, indent=2
                )
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the agent against the MCP server over mTLS.")
    parser.add_argument("task", nargs="?", default="How should an MCP server enforce zero egress in GovCloud?")
    parser.add_argument("--url", default=os.getenv("MCP_URL", "https://localhost:8443/mcp"))
    parser.add_argument("--certs", default=os.getenv("CERT_DIR", "certs"))
    parser.add_argument("--identity", default=os.getenv("AGENT_IDENTITY", "research-agent"), help="which client certificate to present")
    parser.add_argument("--planner", choices=["auto", "llm", "keyword"], default=os.getenv("AGENT_PLANNER", "auto"))
    parser.add_argument("--json", action="store_true", help="print the full run as JSON")
    args = parser.parse_args(argv)

    provider = OllamaProvider(os.environ["OLLAMA_URL"], os.getenv("OLLAMA_MODEL", "llama3.2")) if os.getenv("OLLAMA_URL") else None
    if args.planner == "llm" and provider is None:
        parser.error("--planner llm needs OLLAMA_URL")
    agent = Agent(args.url, ClientCerts.for_identity(args.certs, args.identity), build_planner(args.planner, provider), identity=args.identity)
    run = asyncio.run(agent.run(args.task))
    if args.json:
        print(run.model_dump_json(indent=2))
    else:
        _print_run(run)
    return 0 if run.ok else 1


if __name__ == "__main__":
    sys.exit(main())
