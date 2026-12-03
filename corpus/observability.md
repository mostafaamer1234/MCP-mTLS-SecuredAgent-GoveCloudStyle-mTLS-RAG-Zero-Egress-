# Observability for agent platforms

## Trace context
Each agent run gets one trace identifier that travels with every request in the W3C traceparent header. Server logs, metrics exemplars and audit records carry the same identifier, so an investigator can follow a single run from the plan to each tool call and its authorization decision.

## Structured logs
Logs are written as one JSON object per line with consistent field names. Log analytics tools such as CloudWatch Logs Insights can then filter on fields like the decision, the tool or the principal instead of parsing free text.

## Metrics and alarms
Counters for denied tool calls, blocked outbound connections and failed audit verifications are the security signals worth alarming on. A sudden rise in denials often means a misconfigured agent or someone probing permissions; any blocked egress attempt deserves investigation.

## Cardinality
Metric labels must come from small, fixed sets such as tool names and decision types. Putting request identifiers or user input into labels creates unbounded time series and makes the monitoring system itself unreliable.
