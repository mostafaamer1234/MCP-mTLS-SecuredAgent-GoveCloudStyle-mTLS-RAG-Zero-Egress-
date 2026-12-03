"""Authentication and authorization middleware.

Three enforcement points, outermost first:

1. `ClientIdentityMiddleware` (ASGI): turns the verified client certificate into a
   `ClientIdentity` and stores it in `scope["state"]`. No identity -> 401 (fail closed: this
   only happens if TLS was terminated somewhere that did not pass the identity on).
2. `ToolAuthorizationMiddleware` (ASGI, wraps the MCP endpoint): reads the JSON-RPC body
   once, and for every `tools/call` asks the policy whether this identity may call this
   tool. Denied -> HTTP 403 with a JSON-RPC error, an audit record and a metric, before the
   MCP SDK ever sees the request.
3. `McpToolGuard` (MCP-SDK middleware, inside the protocol layer): re-checks the same
   policy for every `tools/call` (defense in depth, and the only check if the server is
   ever exposed over another transport), hides tools the caller may not use from
   `tools/list`, times every call, and writes the allow / error audit record.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp_types import CallToolResult, ListToolsResult

from .audit import AuditLog
from .identity import IDENTITY_STATE_KEY, ClientIdentity, IdentityResolver, identity_from_scope
from .observability import Metrics, current_trace, trace_from_scope
from .policy import Policy

log = logging.getLogger("govmcp.authz")

FORBIDDEN = -32003  # JSON-RPC server-defined error range
UNAUTHENTICATED = -32001
ASGIApp = Callable[[dict[str, Any], Any, Any], Awaitable[None]]


async def _send_json(send: Any, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode()
    await send(
        {"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]}
    )
    await send({"type": "http.response.body", "body": body})


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class ClientIdentityMiddleware:
    def __init__(self, app: ASGIApp, resolver: IdentityResolver, metrics: Metrics, public_paths: frozenset[str] = frozenset({"/healthz"})):
        self.app = app
        self.resolver = resolver
        self.metrics = metrics
        self.public_paths = public_paths

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") in self.public_paths:
            await self.app(scope, receive, send)
            return
        identity = self.resolver.resolve(scope)
        if identity is None:
            self.metrics.identity_rejected.inc()
            log.warning("request without a verified client identity", extra={"path": scope.get("path")})
            await _send_json(send, 401, _jsonrpc_error(None, UNAUTHENTICATED, "client certificate identity required"))
            return
        scope.setdefault("state", {})[IDENTITY_STATE_KEY] = identity
        await self.app(scope, receive, send)


class ToolAuthorizationMiddleware:
    def __init__(self, app: ASGIApp, policy: Policy, audit: AuditLog, metrics: Metrics, max_body: int = 1_000_000):
        self.app = app
        self.policy = policy
        self.audit = audit
        self.metrics = metrics
        self.max_body = max_body

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return
        body, too_large = await self._read_body(receive)
        if too_large:
            await _send_json(send, 413, _jsonrpc_error(None, -32600, "request body too large"))
            return
        try:
            payload = json.loads(body) if body else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = None  # not our call: the SDK returns the proper JSON-RPC parse error
        messages = payload if isinstance(payload, list) else [payload]
        identity = identity_from_scope(scope)
        for msg in messages:
            if not isinstance(msg, dict) or msg.get("method") != "tools/call":
                continue
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            tool = params.get("name") if isinstance(params.get("name"), str) else None
            decision = self.policy.authorize(identity, tool)
            if not decision.allowed:
                record_denial(self.audit, self.metrics, identity, tool, params.get("arguments"), decision.reason, decision.principal, scope)
                await _send_json(send, 403, _jsonrpc_error(msg.get("id"), FORBIDDEN, "forbidden: tool not permitted for this client identity"))
                return
        await self.app(scope, _replay(body, receive), send)

    async def _read_body(self, receive: Any) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                return b"", True
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        return b"".join(chunks), False


def _replay(body: bytes, receive: Any) -> Any:
    sent = False

    async def replay_receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay_receive


def record_denial(
    audit: AuditLog,
    metrics: Metrics,
    identity: ClientIdentity | None,
    tool: str | None,
    arguments: Any,
    reason: str,
    principal: str | None,
    scope: dict[str, Any] | None,
) -> None:
    trace = trace_from_scope(scope)
    audit.record(
        event="tool_call",
        decision="deny",
        tool=tool,
        principal=principal or (identity.common_name if identity else None),
        cert_fingerprint=identity.fingerprint_sha256 if identity else None,
        args=arguments if arguments is not None else {},
        detail=reason,
        trace_id=trace.trace_id if trace else None,
    )
    metrics.authz_denied.labels(tool or "<none>", reason).inc()
    metrics.tool_calls.labels(tool or "<none>", "deny").inc()
    metrics.audit_records.labels("tool_call", "deny").inc()
    log.warning("tool call denied", extra={"tool": tool, "reason": reason, "principal": principal, "trace_id": trace.trace_id if trace else None})


class McpToolGuard:
    """MCP-SDK `ServerMiddleware`: authorize, time and audit every tool call; filter tools/list."""

    def __init__(self, policy: Policy, audit: AuditLog, metrics: Metrics):
        self.policy = policy
        self.audit = audit
        self.metrics = metrics

    @staticmethod
    def _scope(ctx: ServerRequestContext[Any, Any]) -> dict[str, Any] | None:
        request = ctx.request
        return getattr(request, "scope", None)

    async def __call__(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        if ctx.method == "tools/list":
            return self._filter_tools(ctx, await call_next(ctx))
        if ctx.method != "tools/call":
            return await call_next(ctx)

        scope = self._scope(ctx)
        identity = identity_from_scope(scope) if scope else None
        params = dict(ctx.params or {})
        tool = params.get("name") if isinstance(params.get("name"), str) else None
        arguments = params.get("arguments") or {}
        decision = self.policy.authorize(identity, tool)
        if not decision.allowed:
            record_denial(self.audit, self.metrics, identity, tool, arguments, decision.reason, decision.principal, scope)
            raise MCPError(FORBIDDEN, "forbidden: tool not permitted for this client identity")

        trace = trace_from_scope(scope)
        # The handler runs in the MCP session task, not the HTTP request task, so re-bind the
        # request's trace context here: tool logs and egress-block audit records then carry it.
        trace_token = current_trace.set(trace)
        start = time.perf_counter()
        outcome, detail = "allow", None
        try:
            result = await call_next(ctx)
            if isinstance(result, CallToolResult) and result.is_error:
                outcome, detail = "error", "tool returned an error result"
            return result
        except Exception as exc:
            outcome, detail = "error", type(exc).__name__  # never the message: it may contain caller data
            raise
        finally:
            elapsed = time.perf_counter() - start
            self.audit.record(
                event="tool_call",
                decision=outcome,
                tool=tool,
                principal=decision.principal,
                cert_fingerprint=identity.fingerprint_sha256 if identity else None,
                args=arguments,
                latency_ms=elapsed * 1000,
                detail=detail,
                trace_id=trace.trace_id if trace else None,
            )
            self.metrics.tool_calls.labels(tool or "<none>", outcome).inc()
            self.metrics.tool_latency.labels(tool or "<none>").observe(elapsed)
            self.metrics.audit_records.labels("tool_call", outcome).inc()
            current_trace.reset(trace_token)

    def _filter_tools(self, ctx: ServerRequestContext[Any, Any], result: HandlerResult) -> HandlerResult:
        """Least privilege extends to discovery: a client only sees the tools it may call."""
        scope = self._scope(ctx)
        allowed = self.policy.allowed_tools(identity_from_scope(scope) if scope else None)
        if isinstance(result, ListToolsResult):
            return result.model_copy(update={"tools": [t for t in result.tools if t.name in allowed]})
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return {**result, "tools": [t for t in result["tools"] if isinstance(t, dict) and t.get("name") in allowed]}
        return result
