"""Planners: an LLM planner behind the provider interface, and a deterministic keyword fallback.

`LLMPlanner` shows the model the task and the catalog of tools this client may call (name,
description, input schema), asks for a JSON plan matching `LLMPlanOutput`, parses it with
Pydantic and validates it against the catalog. If the output is invalid it gets one repair
round with the validation error. Any failure raises `PlanningError`.

`FallbackPlanner` tries the LLM planner and, on `PlanningError` (bad output) or
`LLMUnavailable` (no model, timeout, egress blocked), uses `KeywordPlanner`, recording why.
The agent therefore always has a valid plan, and the run log says which planner made it.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Protocol

from pydantic import ValidationError

from llm_providers import LLMProvider, LLMUnavailable

from .plan import LLMPlanOutput, Plan, PlanValidationError, ToolCall, ToolSpec, validate_plan

log = logging.getLogger("govmcp.agent.planner")

_AUDIT_WORDS = frozenset({"audit", "log", "logs", "tamper", "tampered", "chain", "integrity"})
_STATUS_WORDS = frozenset({"status", "verify", "intact", "check", "healthy"})
_SEARCH_ONLY_WORDS = frozenset({"find", "list", "search", "show", "which", "passages", "sources"})
_WORD = re.compile(r"[a-z]+")

SYSTEM_PROMPT = (
    "You are the planner for a security-sensitive agent. Choose the smallest sequence of tool calls "
    "that accomplishes the task, using only the tools listed. Reply with JSON only, matching the schema. "
    "Each step has an id (s1, s2, ...), a tool name, arguments that match the tool's input schema, and a short reason. "
    "Never invent tools or arguments, and never repeat a call: one answer call per distinct question is enough."
)


class PlanningError(RuntimeError):
    pass


class Planner(Protocol):
    async def plan(self, task: str, catalog: dict[str, ToolSpec]) -> Plan: ...


class KeywordPlanner:
    """Deterministic rules over the task words, restricted to the tools in the catalog."""

    async def plan(self, task: str, catalog: dict[str, ToolSpec]) -> Plan:
        words = set(_WORD.findall(task.lower()))
        steps: list[ToolCall] = []
        if "audit_status" in catalog and words & _AUDIT_WORDS and words & _STATUS_WORDS:
            steps.append(ToolCall(id="s1", tool="audit_status", arguments={"recent": 5}, reason="task asks about audit log integrity"))
        else:
            if "search_docs" in catalog:
                steps.append(ToolCall(id="s1", tool="search_docs", arguments={"query": task, "top_k": 4}, reason="retrieve evidence first"))
            if "rag_answer" in catalog and not (words & _SEARCH_ONLY_WORDS and "search_docs" in catalog):
                steps.append(ToolCall(id=f"s{len(steps) + 1}", tool="rag_answer", arguments={"query": task}, reason="answer from the retrieved sources"))
        if not steps:
            raise PlanningError("none of the tools this client may call fit the task")
        plan = Plan(steps=steps, planner="keyword")
        validate_plan(plan, catalog)
        return plan


class LLMPlanner:
    def __init__(self, provider: LLMProvider, *, max_steps: int = 4, repairs: int = 1):
        self.provider = provider
        self.max_steps = max_steps
        self.repairs = repairs

    def _prompt(self, task: str, catalog: dict[str, ToolSpec], error: str | None) -> str:
        tools = [{"name": s.name, "description": s.description, "input_schema": s.input_schema} for s in catalog.values()]
        prompt = (
            f"Tools:\n{json.dumps(tools, indent=1)}\n\nTask: {task}\n\nUse as few steps as possible (one or two is typical; never more than {self.max_steps})."
        )
        if error:
            prompt += f"\n\nYour previous plan was rejected: {error}\nReturn a corrected plan."
        return prompt

    async def plan(self, task: str, catalog: dict[str, ToolSpec]) -> Plan:
        if not catalog:
            raise PlanningError("no tools available to this client")
        error: str | None = None
        for _ in range(1 + self.repairs):
            raw = await self.provider.generate(self._prompt(task, catalog, error), system=SYSTEM_PROMPT, json_schema=LLMPlanOutput.model_json_schema())
            try:
                parsed = LLMPlanOutput.model_validate_json(_extract_json(raw))
                validate_plan(parsed, catalog, self.max_steps)
                return Plan(steps=parsed.steps, planner="llm")
            except (ValidationError, PlanValidationError, ValueError) as exc:
                error = str(exc).splitlines()[0][:300]
                log.info("LLM plan rejected", extra={"error": error})
        raise PlanningError(f"LLM did not produce a valid plan: {error}")


def _extract_json(text: str) -> str:
    """Accept bare JSON or JSON wrapped in a markdown fence."""
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{") :] if "{" in text else text
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in LLM output")
    return text[start : end + 1]


class FallbackPlanner:
    def __init__(self, primary: LLMPlanner | None, fallback: KeywordPlanner | None = None):
        self.primary = primary
        self.fallback = fallback or KeywordPlanner()

    async def plan(self, task: str, catalog: dict[str, ToolSpec]) -> Plan:
        if self.primary is None:
            return (await self.fallback.plan(task, catalog)).model_copy(update={"fallback_reason": "no LLM configured"})
        try:
            return await self.primary.plan(task, catalog)
        except (PlanningError, LLMUnavailable) as exc:
            log.warning("falling back to keyword planner", extra={"reason": str(exc)[:300]})
            plan = await self.fallback.plan(task, catalog)
            return plan.model_copy(update={"fallback_reason": f"{type(exc).__name__}: {exc}"[:300]})
