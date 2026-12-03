"""Planner (LLM + fallback), executor (timeouts, retries, guards, output validation), providers."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from mcp.shared.exceptions import MCPError
from mcp_types import CallToolResult, TextContent

from agents.executor import Executor, ExecutorConfig, StepStatus
from agents.plan import Plan, ToolCall, ToolSpec, validate_plan
from agents.planner import FallbackPlanner, KeywordPlanner, LLMPlanner, PlanningError
from agents.verifier import verify
from llm_providers import FakeLLM, LLMUnavailable, OllamaProvider

SEARCH_OUT = {
    "type": "object",
    "properties": {"query": {"type": "string"}, "hits": {"type": "array"}, "snippets": {"type": "array"}},
    "required": ["query", "hits", "snippets"],
}
CATALOG = {
    "search_docs": ToolSpec(
        name="search_docs",
        input_schema={"type": "object", "properties": {"query": {"type": "string"}, "top_k": {"type": "integer"}}, "required": ["query"]},
        output_schema=SEARCH_OUT,
        read_only=True,
        idempotent=True,
    ),
    "rag_answer": ToolSpec(
        name="rag_answer",
        input_schema={"type": "object", "properties": {"query": {"type": "string"}, "top_k": {"type": "integer"}}, "required": ["query"]},
        read_only=True,
        idempotent=True,
    ),
    "post_entry": ToolSpec(name="post_entry", input_schema={"type": "object", "properties": {"amount": {"type": "number"}}}),  # not idempotent
}
GOOD_SEARCH = {"query": "q", "hits": [{"id": 1}], "snippets": ["s"]}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# --- planning --------------------------------------------------------------------------------
def llm_plan(*steps: dict[str, Any]) -> str:
    return json.dumps({"steps": list(steps)})


def test_llm_planner_returns_validated_typed_plan():
    fake = FakeLLM([llm_plan({"id": "s1", "tool": "search_docs", "arguments": {"query": "kms"}, "reason": "find"})])
    plan = run(LLMPlanner(fake).plan("find kms docs", CATALOG))
    assert plan.planner == "llm" and plan.steps[0].tool == "search_docs"
    assert fake.schemas[0]["properties"]["steps"]  # structured-output schema was sent
    assert "post_entry" in fake.prompts[0]  # the model sees exactly the catalog it was given


def test_llm_planner_repairs_once_then_gives_up():
    bad = llm_plan({"id": "s1", "tool": "delete_everything", "arguments": {}})
    good = llm_plan({"id": "s1", "tool": "search_docs", "arguments": {"query": "x"}})
    fake = FakeLLM([bad, good])
    assert run(LLMPlanner(fake).plan("x", CATALOG)).steps[0].tool == "search_docs"
    assert "delete_everything" in fake.prompts[1]  # the rejection reason is fed back
    with pytest.raises(PlanningError):
        run(LLMPlanner(FakeLLM([bad, bad])).plan("x", CATALOG))


@pytest.mark.parametrize(
    "raw",
    [
        "not json at all",
        llm_plan({"id": "s1", "tool": "search_docs", "arguments": {"query": 42}}),  # wrong type
        llm_plan({"id": "s1", "tool": "search_docs", "arguments": {"query": "x", "shell": "rm -rf /"}}),  # unknown arg
        llm_plan(*[{"id": f"s{i}", "tool": "search_docs", "arguments": {"query": f"x{i}"}} for i in range(1, 9)]),  # too many steps
        llm_plan(*[{"id": f"s{i}", "tool": "rag_answer", "arguments": {"query": "same"}} for i in (1, 2)]),  # repeated call
    ],
)
def test_invalid_llm_plans_fall_back_to_keywords(raw):
    plan = run(FallbackPlanner(LLMPlanner(FakeLLM([raw, raw]))).plan("How do workloads reach KMS?", CATALOG))
    assert plan.planner == "keyword" and plan.fallback_reason
    assert [s.tool for s in plan.steps] == ["search_docs", "rag_answer"]


def test_unavailable_llm_falls_back():
    plan = run(FallbackPlanner(LLMPlanner(FakeLLM([LLMUnavailable("connection refused")]))).plan("q", CATALOG))
    assert plan.planner == "keyword" and "LLMUnavailable" in plan.fallback_reason


def test_fenced_json_is_accepted():
    raw = "```json\n" + llm_plan({"id": "s1", "tool": "rag_answer", "arguments": {"query": "x"}}) + "\n```"
    assert run(LLMPlanner(FakeLLM([raw])).plan("x", CATALOG)).steps[0].tool == "rag_answer"


def test_keyword_planner_respects_the_catalog():
    readonly = {"search_docs": CATALOG["search_docs"]}
    assert [s.tool for s in run(KeywordPlanner().plan("How do workloads reach KMS?", readonly)).steps] == ["search_docs"]
    with pytest.raises(PlanningError):
        run(KeywordPlanner().plan("anything", {}))


def test_validate_plan_rejects_tools_outside_catalog():
    with pytest.raises(ValueError, match="not available"):
        validate_plan(Plan(steps=[ToolCall(id="s1", tool="audit_status")]), CATALOG)


# --- execution -------------------------------------------------------------------------------
class FakeSession:
    def __init__(self, script: dict[str, list[Any]]):
        self.script = script
        self.calls: list[str] = []

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        self.calls.append(name)
        item = self.script[name].pop(0)
        if isinstance(item, BaseException):
            raise item
        if item == "hang":
            await asyncio.sleep(10)
        return item


def ok(structured: dict[str, Any]) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text="{}")], structured_content=structured)


async def no_sleep(_: float) -> None:
    return None


def plan_of(*tools: str) -> Plan:
    args = {"post_entry": {"amount": 1}}
    return Plan(steps=[ToolCall(id=f"s{i}", tool=t, arguments=args.get(t, {"query": "q"})) for i, t in enumerate(tools, 1)])


def execute(session: FakeSession, plan: Plan, **cfg: Any) -> list[Any]:
    config = ExecutorConfig(**({"step_timeout_s": 0.05, "max_attempts": 3} | cfg))
    return run(Executor(session, config, sleep=no_sleep).run(plan, CATALOG))


def test_timeouts_are_retried_for_idempotent_tools():
    session = FakeSession({"search_docs": ["hang", "hang", ok(GOOD_SEARCH)]})
    [outcome] = execute(session, plan_of("search_docs"))
    assert outcome.status == StepStatus.OK and outcome.attempts == 3


def test_transport_errors_exhaust_retries():
    session = FakeSession({"search_docs": [ConnectionResetError("reset")] * 3})
    [outcome] = execute(session, plan_of("search_docs"))
    assert outcome.status == StepStatus.TRANSPORT_ERROR and outcome.attempts == 3


def test_non_idempotent_tools_are_never_retried():
    session = FakeSession({"post_entry": ["hang", ok({})]})
    [outcome] = execute(session, plan_of("post_entry"))
    assert outcome.status == StepStatus.TIMEOUT and session.calls == ["post_entry"]


def test_denial_is_not_retried_and_stops_the_plan():
    session = FakeSession({"search_docs": [MCPError(-32003, "forbidden")], "rag_answer": []})
    outcomes = execute(session, plan_of("search_docs", "rag_answer"))
    assert [o.status for o in outcomes] == [StepStatus.DENIED, StepStatus.SKIPPED]
    assert session.calls == ["search_docs"]


def test_tool_error_is_not_retried():
    err = CallToolResult(content=[TextContent(type="text", text="boom")], is_error=True)
    [outcome] = execute(FakeSession({"search_docs": [err]}), plan_of("search_docs"))
    assert outcome.status == StepStatus.TOOL_ERROR and outcome.attempts == 1 and "boom" in outcome.detail


def test_output_must_match_the_published_schema():
    [outcome] = execute(FakeSession({"search_docs": [ok({"query": "q"})]}), plan_of("search_docs"))
    assert outcome.status == StepStatus.INVALID_OUTPUT and "required" in outcome.detail


def test_domain_verification_runs_after_schema_validation():
    [outcome] = execute(FakeSession({"search_docs": [ok({"query": "q", "hits": [], "snippets": []})]}), plan_of("search_docs"))
    assert outcome.status == StepStatus.VERIFICATION_FAILED


def test_max_steps_guard():
    plan = plan_of("search_docs", "search_docs", "search_docs")
    outcomes = execute(FakeSession({"search_docs": [ok(GOOD_SEARCH)] * 3}), plan, max_steps=2)
    assert all(o.status == StepStatus.SKIPPED for o in outcomes)


def test_backoff_is_capped_full_jitter():
    ex = Executor(FakeSession({}), ExecutorConfig(backoff_base_s=1, backoff_max_s=3))
    assert all(0 <= ex.backoff(a) <= min(3, 2 ** (a - 1)) for a in range(1, 8) for _ in range(20))


@pytest.mark.parametrize(
    ("answer", "ok_"),
    [
        ("Use VPC endpoints [1].", True),
        ("Use VPC endpoints.", False),
        ("Use VPC endpoints [3].", False),
        ("Use VPC endpoints [1]. Also NAT is fine.", False),  # second sentence uncited
    ],
)
def test_verifier_requires_grounded_citations(answer, ok_):
    result = {"answer": answer, "citations": [{"id": 1, "chunk_id": "zero-egress/x#1"}]}
    assert verify("rag_answer", result).ok is ok_


# --- providers -------------------------------------------------------------------------------
def test_ollama_provider_request_shape_and_errors():
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"message": {"content": '{"steps": []}'}})

    provider = OllamaProvider("http://ollama:11434", "llama3.2", transport=httpx.MockTransport(handler))
    assert run(provider.generate("hi", system="sys", json_schema={"type": "object"})) == '{"steps": []}'
    assert seen[0]["format"] == {"type": "object"} and seen[0]["options"]["temperature"] == 0
    assert seen[0]["messages"][0] == {"role": "system", "content": "sys"}

    failing = OllamaProvider("http://ollama:11434", "m", transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    with pytest.raises(LLMUnavailable):
        run(failing.generate("hi"))
    empty = OllamaProvider("http://ollama:11434", "m", transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"message": {"content": " "}})))
    with pytest.raises(LLMUnavailable):
        run(empty.generate("hi"))
