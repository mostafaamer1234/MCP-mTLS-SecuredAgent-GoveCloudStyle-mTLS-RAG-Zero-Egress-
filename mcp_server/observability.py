"""Structured logs with trace ids, W3C trace-context propagation, and Prometheus metrics.

* Every HTTP request gets a trace context: taken from the caller's `traceparent` header
  (the agent sends one per run) or created here. It is stored in a contextvar for logs in
  this task, in `scope["state"]` for code that runs in other tasks (the MCP session task),
  echoed back in the `traceparent` response header, and written into every audit record.
  One trace id therefore joins the agent's run log, the server's JSON logs and the audit trail.
* Logs are one JSON object per line (CloudWatch Logs Insights and metric filters parse them).
* Metrics are exposed in Prometheus text format at /metrics (scraped in-VPC, or shipped via
  the CloudWatch agent). Each app gets its own registry so tests can build several apps.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

TRACE_STATE_KEY = "trace"
_TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_KNOWN_ROUTES = frozenset({"/mcp", "/healthz", "/readyz", "/metrics", "/whoami"})


@dataclass(frozen=True)
class TraceContext:
    trace_id: str
    span_id: str
    parent_span_id: str | None = None

    @classmethod
    def new(cls) -> TraceContext:
        return cls(secrets.token_hex(16), secrets.token_hex(8))

    @classmethod
    def from_traceparent(cls, header: str | None) -> TraceContext:
        """Continue the caller's trace (new span) or start a new one if the header is missing/invalid."""
        m = _TRACEPARENT.match(header.strip().lower()) if header else None
        if not m or m.group(1) == "0" * 32 or m.group(2) == "0" * 16:
            return cls.new()
        return cls(m.group(1), secrets.token_hex(8), parent_span_id=m.group(2))

    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-01"


current_trace: contextvars.ContextVar[TraceContext | None] = contextvars.ContextVar("current_trace", default=None)


def trace_from_scope(scope: dict[str, Any] | None) -> TraceContext | None:
    if not scope:
        return None
    t = (scope.get("state") or {}).get(TRACE_STATE_KEY)
    return t if isinstance(t, TraceContext) else None


# --- logging -------------------------------------------------------------------------------
_RESERVED = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {"message", "asctime", "color_message"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        trace = current_trace.get()
        if trace is not None:
            out["trace_id"], out["span_id"] = trace.trace_id, trace.span_id
        for key, value in vars(record).items():
            if key not in _RESERVED and not key.startswith("_"):
                out[key] = value
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


def configure_logging(level: str = "INFO", json_logs: bool = True) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter() if json_logs else logging.Formatter("%(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)


# --- metrics -------------------------------------------------------------------------------
class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        r = self.registry
        self.http_requests = Counter("mcp_http_requests_total", "HTTP requests", ["route", "method", "status"], registry=r)
        self.http_latency = Histogram("mcp_http_request_duration_seconds", "HTTP request latency", ["route"], registry=r)
        self.tool_calls = Counter("mcp_tool_calls_total", "Tool calls by outcome", ["tool", "decision"], registry=r)
        self.tool_latency = Histogram(
            "mcp_tool_duration_seconds", "Tool execution latency", ["tool"], registry=r, buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)
        )
        self.authz_denied = Counter("mcp_authz_denied_total", "Authorization denials", ["tool", "reason"], registry=r)
        self.identity_rejected = Counter("mcp_identity_rejected_total", "Requests without a usable client identity", registry=r)
        self.egress_blocked = Counter("mcp_egress_blocked_total", "Outbound actions blocked by the zero-egress guard", ["kind"], registry=r)
        self.audit_records = Counter("mcp_audit_records_total", "Audit records written", ["event", "decision"], registry=r)
        self.retrieval_chunks = Gauge("mcp_retrieval_chunks", "Chunks in the retrieval index", registry=r)

    def render(self) -> bytes:
        return generate_latest(self.registry)


def route_label(path: str) -> str:
    """Bounded label set: unknown paths collapse to 'other' so labels cannot explode."""
    path = path.rstrip("/") or "/"
    return path if path in _KNOWN_ROUTES else "other"


class TraceMiddleware:
    """ASGI middleware: trace context, request metrics and one JSON access log line per request."""

    def __init__(self, app: Any, metrics: Metrics, logger: logging.Logger | None = None):
        self.app = app
        self.metrics = metrics
        self.log = logger or logging.getLogger("govmcp.access")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        raw = headers.get(b"traceparent")
        trace = TraceContext.from_traceparent(raw.decode("latin-1") if raw else None)
        scope.setdefault("state", {})[TRACE_STATE_KEY] = trace
        token = current_trace.set(trace)
        status = 500
        start = time.perf_counter()

        async def send_with_trace(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message.setdefault("headers", [])
                message["headers"] = [*message["headers"], (b"traceparent", trace.traceparent().encode())]
            await send(message)

        try:
            await self.app(scope, receive, send_with_trace)
        finally:
            elapsed = time.perf_counter() - start
            route = route_label(scope.get("path", ""))
            self.metrics.http_requests.labels(route, scope.get("method", ""), str(status)).inc()
            self.metrics.http_latency.labels(route).observe(elapsed)
            if route != "/healthz":
                self.log.info("request", extra={"route": route, "method": scope.get("method"), "status": status, "duration_ms": round(elapsed * 1000, 2)})
            current_trace.reset(token)
