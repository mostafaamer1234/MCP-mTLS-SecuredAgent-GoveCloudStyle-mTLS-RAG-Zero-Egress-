"""Typed plans. Whatever produces a plan (an LLM or the keyword rules), it is a `Plan` and it is
validated against the live tool catalog before anything runs.

The catalog comes from the server's `tools/list`, which the server already filters to the
tools this client's certificate may call. So the planner never even sees a forbidden tool,
and if a plan names one anyway, validation rejects it before a request is sent.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, Field, field_validator

MAX_STEPS = 6


class ToolSpec(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    read_only: bool = False
    idempotent: bool = False

    @classmethod
    def from_mcp(cls, tool: Any) -> ToolSpec:
        ann = getattr(tool, "annotations", None)
        return cls(
            name=tool.name,
            description=tool.description or "",
            input_schema=tool.input_schema or {},
            output_schema=tool.output_schema,
            read_only=bool(ann and ann.read_only_hint),
            idempotent=bool(ann and (ann.idempotent_hint or ann.read_only_hint)),
        )


class ToolCall(BaseModel):
    id: str = Field(pattern=r"^s[1-9][0-9]?$", description="Step id: s1, s2, ...")
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=300)


class Plan(BaseModel):
    steps: list[ToolCall] = Field(min_length=1, max_length=MAX_STEPS)
    planner: Literal["llm", "keyword"] = "keyword"
    fallback_reason: str | None = None

    @field_validator("steps")
    @classmethod
    def _unique_ids(cls, steps: list[ToolCall]) -> list[ToolCall]:
        ids = [s.id for s in steps]
        if len(ids) != len(set(ids)):
            raise ValueError("step ids must be unique")
        return steps


class LLMPlanOutput(BaseModel):
    """What the LLM is asked to return (JSON schema is sent as the structured-output format)."""

    steps: list[ToolCall] = Field(min_length=1, max_length=MAX_STEPS)


class PlanValidationError(ValueError):
    pass


def validate_plan(plan: Plan | LLMPlanOutput, catalog: dict[str, ToolSpec], max_steps: int = MAX_STEPS) -> None:
    """Reject unknown tools, too many or repeated steps, and arguments that do not match the tool's input schema."""
    if len(plan.steps) > max_steps:
        raise PlanValidationError(f"plan has {len(plan.steps)} steps; the limit is {max_steps}")
    seen: dict[str, str] = {}
    for step in plan.steps:  # small models like to repeat themselves; a repeated call adds cost, not evidence
        key = f"{step.tool}:{json.dumps(step.arguments, sort_keys=True)}"
        if key in seen:
            raise PlanValidationError(f"{step.id} repeats {seen[key]} (same tool and arguments)")
        seen[key] = step.id
    for step in plan.steps:
        spec = catalog.get(step.tool)
        if spec is None:
            raise PlanValidationError(f"{step.id}: tool {step.tool!r} is not available to this client")
        known_args = set((spec.input_schema.get("properties") or {}).keys())
        if unknown := sorted(set(step.arguments) - known_args):
            raise PlanValidationError(f"{step.id}: unknown arguments for {step.tool!r}: {unknown}")
        try:
            errors = sorted(Draft202012Validator(spec.input_schema).iter_errors(step.arguments), key=lambda e: list(e.path))
        except SchemaError as exc:
            raise PlanValidationError(f"{step.id}: tool {step.tool!r} publishes an invalid input schema") from exc
        if errors:
            raise PlanValidationError(f"{step.id}: invalid arguments for {step.tool!r}: {errors[0].message}")
