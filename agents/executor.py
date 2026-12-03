"""Plan executor: timeouts, bounded retries, a max-steps guard, and output validation.

For each step:

1. Per-attempt timeout (`asyncio.wait_for`).
2. Retry only what is safe and worth retrying: transport failures, timeouts and server-side
   internal errors, and only for tools the server marks read-only or idempotent (MCP tool
   annotations). A denied call (HTTP 403 / FORBIDDEN) or a tool error is never retried: the
   answer would be the same, and retrying a non-idempotent tool could repeat a side effect.
   Backoff is exponential with full jitter, capped.
3. Validate `structured_content` against the tool's published output schema (JSON Schema).
4. Run the domain verifier (citations, chain integrity).

The run stops at the first failed step by default, so a bad result never feeds the next
step. Every step gets an outcome with status, attempts and latency for the run log.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

import httpx2
from jsonschema import Draft202012Validator
from mcp.shared.exceptions import MCPError
from pydantic import BaseModel

from .plan import MAX_STEPS, Plan, ToolSpec
from .verifier import verify

log = logging.getLogger("govmcp.agent.executor")

FORBIDDEN = -32003
INTERNAL_ERROR = -32603
_RETRYABLE_MCP_CODES = frozenset({INTERNAL_ERROR})


class StepStatus(StrEnum):
    OK = "ok"
    DENIED = "denied"
    TOOL_ERROR = "tool_error"
    INVALID_OUTPUT = "invalid_output"
    VERIFICATION_FAILED = "verification_failed"
    TIMEOUT = "timeout"
    TRANSPORT_ERROR = "transport_error"
    SKIPPED = "skipped"


class StepOutcome(BaseModel):
    step_id: str
    tool: str
    status: StepStatus
    attempts: int = 0
    latency_ms: float = 0.0
    result: dict[str, Any] | None = None
    detail: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == StepStatus.OK


class ToolSession(Protocol):
    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any: ...


@dataclass(frozen=True)
class ExecutorConfig:
    step_timeout_s: float = 30.0
    max_attempts: int = 3
    backoff_base_s: float = 0.25
    backoff_max_s: float = 4.0
    max_steps: int = MAX_STEPS
    stop_on_failure: bool = True


class _Retryable(Exception):
    def __init__(self, status: StepStatus, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


class Executor:
    def __init__(
        self,
        session: ToolSession,
        config: ExecutorConfig | None = None,
        *,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ):
        self.session = session
        self.config = config or ExecutorConfig()
        self._sleep = sleep
        self._rng = rng or random.Random()  # noqa: S311 - jitter, not crypto

    def backoff(self, attempt: int) -> float:
        cap = min(self.config.backoff_max_s, self.config.backoff_base_s * (2 ** (attempt - 1)))
        return self._rng.uniform(0, cap)  # full jitter

    async def run(self, plan: Plan, catalog: dict[str, ToolSpec]) -> list[StepOutcome]:
        outcomes: list[StepOutcome] = []
        if len(plan.steps) > self.config.max_steps:  # plans are validated already; this guards direct callers
            return [StepOutcome(step_id=s.id, tool=s.tool, status=StepStatus.SKIPPED, detail="plan exceeds max_steps") for s in plan.steps]
        halted = False
        for step in plan.steps:
            if halted:
                outcomes.append(StepOutcome(step_id=step.id, tool=step.tool, status=StepStatus.SKIPPED, detail="previous step failed"))
                continue
            outcome = await self._run_step(step.id, step.tool, step.arguments, catalog.get(step.tool))
            outcomes.append(outcome)
            log.info("step finished", extra={"step": step.id, "tool": step.tool, "status": outcome.status.value, "attempts": outcome.attempts})
            if not outcome.ok and self.config.stop_on_failure:
                halted = True
        return outcomes

    async def _run_step(self, step_id: str, tool: str, arguments: dict[str, Any], spec: ToolSpec | None) -> StepOutcome:
        start = time.perf_counter()

        def done(status: StepStatus, attempts: int, result: dict[str, Any] | None = None, detail: str | None = None) -> StepOutcome:
            return StepOutcome(
                step_id=step_id,
                tool=tool,
                status=status,
                attempts=attempts,
                latency_ms=round((time.perf_counter() - start) * 1000, 2),
                result=result,
                detail=detail,
            )

        if spec is None:
            return done(StepStatus.DENIED, 0, detail="tool not in this client's catalog")
        attempts_allowed = self.config.max_attempts if spec.idempotent else 1
        last: _Retryable | None = None
        for attempt in range(1, attempts_allowed + 1):
            try:
                res = await self._call_once(tool, arguments)
            except _Retryable as exc:
                last = exc
                if attempt < attempts_allowed:
                    await self._sleep(self.backoff(attempt))
                continue
            except MCPError as exc:
                status = StepStatus.DENIED if exc.code == FORBIDDEN else StepStatus.TOOL_ERROR
                return done(status, attempt, detail=f"MCP error {exc.code}: {exc.message}")

            if getattr(res, "is_error", False):
                text = " ".join(getattr(c, "text", "") for c in (res.content or []))[:300]
                return done(StepStatus.TOOL_ERROR, attempt, detail=text or "tool returned an error")
            structured = res.structured_content if isinstance(res.structured_content, dict) else None
            if spec.output_schema:
                errors = list(Draft202012Validator(spec.output_schema).iter_errors(structured if structured is not None else {}))
                if structured is None or errors:
                    return done(StepStatus.INVALID_OUTPUT, attempt, structured, errors[0].message if errors else "missing structured content")
            verdict = verify(tool, structured)
            if not verdict.ok:
                return done(StepStatus.VERIFICATION_FAILED, attempt, structured, verdict.reason)
            return done(StepStatus.OK, attempt, structured, verdict.reason)
        assert last is not None
        return done(last.status, attempts_allowed, detail=last.detail)

    async def _call_once(self, tool: str, arguments: dict[str, Any]) -> Any:
        try:
            return await asyncio.wait_for(self.session.call_tool(tool, arguments), timeout=self.config.step_timeout_s)
        except TimeoutError as exc:
            raise _Retryable(StepStatus.TIMEOUT, f"no response within {self.config.step_timeout_s}s") from exc
        except MCPError as exc:
            if exc.code in _RETRYABLE_MCP_CODES:
                raise _Retryable(StepStatus.TRANSPORT_ERROR, f"MCP error {exc.code}: {exc.message}") from exc
            raise
        except (OSError, httpx2.TransportError) as exc:  # connection reset/refused, TLS failures
            raise _Retryable(StepStatus.TRANSPORT_ERROR, f"{type(exc).__name__}: {exc}") from exc
