"""Trace context, structured logs and bounded metric labels."""

from __future__ import annotations

import json
import logging

from mcp_server.observability import JsonFormatter, Metrics, TraceContext, current_trace, route_label


def test_traceparent_is_continued_or_started():
    parent = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
    t = TraceContext.from_traceparent(parent)
    assert t.trace_id == "a" * 32 and t.parent_span_id == "b" * 16 and t.span_id != "b" * 16
    for bad in (None, "", "garbage", "00-" + "0" * 32 + "-" + "b" * 16 + "-01"):
        fresh = TraceContext.from_traceparent(bad)
        assert len(fresh.trace_id) == 32 and fresh.parent_span_id is None
    assert TraceContext.from_traceparent(t.traceparent()).trace_id == t.trace_id


def test_json_logs_carry_trace_id_and_extra_fields():
    trace = TraceContext.new()
    token = current_trace.set(trace)
    try:
        record = logging.LogRecord("govmcp.test", logging.INFO, __file__, 1, "tool call denied", None, None)
        record.tool = "rag_answer"
        out = json.loads(JsonFormatter().format(record))
    finally:
        current_trace.reset(token)
    assert out["msg"] == "tool call denied" and out["trace_id"] == trace.trace_id and out["tool"] == "rag_answer"


def test_route_labels_are_bounded():
    assert route_label("/mcp/") == "/mcp"
    assert route_label("/admin/../../etc/passwd") == "other"


def test_metrics_render_prometheus_text():
    m = Metrics()
    m.tool_calls.labels("search_docs", "allow").inc()
    assert b'mcp_tool_calls_total{decision="allow",tool="search_docs"} 1.0' in m.render()
