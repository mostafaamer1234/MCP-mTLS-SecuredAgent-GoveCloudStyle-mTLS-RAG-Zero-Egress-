# UPGRADE: v1 prototype → v2 SDK rebuild → v3 production upgrade (branch `production-upgrade`)

This document says what changed and why, how the system fits together, how one request moves through it, what the tradeoffs are, and how to explain it in plain English.

## 1. What changed and why

The project has three versions in git:

- **v1** (Feb 2026): a FastAPI app with mocked tools. It did not actually require a client certificate.
- **v2** (Nov 2026): rebuilt on the official MCP SDK. It enforced mTLS and added scoped bearer tokens, a monkeypatch egress guard, a hash-chained log and BM25 retrieval.
- **This upgrade (v3)** closes the gaps that remained between the resume and the code.

| Area | Before (v2) | Now | Why it matters |
|---|---|---|---|
| **Web framework** | The MCP SDK's own Starlette app (the resume said FastAPI) | A **FastAPI** app that mounts the MCP Streamable HTTP endpoint and adds `/healthz`, `/readyz`, `/whoami` and `/metrics` | The resume claim is now true, and the operational endpoints have a natural home. |
| **Identity** | Any certificate from the CA was accepted; identity came from a **bearer token** that was not bound to the certificate | Identity **comes from the verified client certificate** (CN + SPIFFE URI SAN). Tokens are gone. | A stolen token is useless without the private key, and the "enrolled workload holding another agent's token" bug cannot happen. |
| **Getting the cert into the app** | Not possible: uvicorn does not expose the peer certificate | `MtlsH11Protocol` fills the standard ASGI **TLS extension** from the SSL object | Authorization can act on *who* connected, not only *that* someone with a cert connected. |
| **Authorization** | A decorator per tool; a denial came back as a tool error with the required scope in the message | Three layers: an ASGI gate (**HTTP 403** + audit before the SDK), SDK middleware that re-checks and **filters `tools/list`**, and deny reasons kept out of client responses | Least privilege covers discovery too. Clients cannot map permissions. Non-HTTP transports stay protected. |
| **Agent** | A two-branch keyword rule | An **LLM planner** behind a provider interface, a **Pydantic plan** validated against the per-identity catalog, one repair round, keyword fallback, and an **executor** with timeouts, retries only for idempotent tools, a max-steps guard and **output-schema validation** | This is a real plan-select-execute agent that still cannot exceed its permissions or loop. |
| **RAG** | BM25 over heading chunks and an extractive answer | Ingestion + sentence-window chunking with stable chunk ids and checksums, **BM25 + embeddings**, **RRF fusion**, coverage **reranking**, chunk-id **citations**, server-side **grounding check**, and an LLM answer accepted **only if grounded** | Better recall on paraphrases and morphology (eval: R@3 0.844 → 0.906), citations that point at exact text, and no ungrounded model output. |
| **Embeddings** | None | A deterministic hashing embedder by default, plus an optional local **all-MiniLM-L6-v2** loaded from disk with the egress guard active | It works fully offline. A real model is an opt-in that never downloads at runtime. |
| **Zero egress** | Monkeypatched `socket.connect`/`create_connection`. It missed `connect_ex`, UDP and DNS, and blocked allowlisted *hostnames* at their resolved IP. | A **PEP 578 audit hook** covers connect and connect_ex (including asyncio), sendto/sendmsg, DNS and reverse DNS, and subprocesses. Hostnames are resolved at install. Proxy env vars produce a warning. | It closes the bypasses the v2 study guide listed, and the hostname bug is fixed and tested. |
| **Audit log** | Hash chain with plain SHA-256 argument hashes. Several writers forked the chain, truncation went undetected, and there was no CLI. | **seq** numbers, **flock** appends that read the tail from the file, **HMAC-SHA256** argument digests, **external anchors** that catch truncation and rewrites, and a **verifier CLI** (`govmcp-audit`, exit codes 0/1/2) | The log is safe with several processes, can't be dictionary-tested without the key, and can be checked by someone other than the writer. |
| **Observability** | None | **W3C traceparent** from the agent through the server logs and the audit records, **JSON logs**, and **Prometheus** metrics (tool calls, latency, denials by reason, egress blocks, identity rejections) | One trace id joins the run log, the server logs and the audit trail. Security signals can raise alarms. |
| **GovCloud mapping** | A README table | **Terraform**: API Gateway mTLS (S3 trust store), Private CA, ECS Fargate, VPC endpoints with no IGW or NAT, flow logs, KMS, metric filters and alarms, Firehose to S3 Object Lock. **Policy-as-code tests** check the invariants. | The mapping is concrete and reviewable. CI runs `terraform validate`. Nothing has been applied. |
| **Delivery** | Dockerfile + compose | Hardened image with a health check over mTLS, compose on an **internal-only network**, a Makefile, `.env.example`, and CI (lint, tests, eval, terraform, blocking pip-audit, a key-tracking check, and a container smoke run on an internal network) | It can be reproduced from a clean checkout. |

Two fixes came from running the agent against a real local model (llama3.2) instead of only the fake:

1. The model padded plans with repeated `rag_answer` calls. Repeated `(tool, arguments)` pairs are now invalid, and the planner's budget is 4.
2. Some model answers had no citations. The server now runs the grounding check on the model's answer and falls back to the extractive answer when the check fails.

## 2. Architecture

```
                         ┌──────────────────────────── agents/ ─────────────────────────────┐
 task ──► orchestrator ──► tools/list (filtered per cert) ──► Planner ──► Plan (Pydantic) ──► Executor ──► Verifier
                         │                                   LLM │ keyword fallback       timeouts, retries (idempotent only),
                         │                                                                max steps, output JSON-schema check
                         └─────────────── one httpx2 client: client cert + traceparent ────────────────────────────┘
                                                        │ TLS 1.2+, CERT_REQUIRED
 ┌──────────────────────────────────────────── mcp_server/ (uvicorn + FastAPI) ─────────────────────────────────────┐
 │ MtlsH11Protocol: verified peer cert ──► scope.extensions.tls                                                      │
 │ TraceMiddleware: trace context, request metrics, JSON access log                                                  │
 │ ClientIdentityMiddleware: cert ──► ClientIdentity (CN, URI SAN, sha256)      no identity ──► 401                 │
 │ FastAPI routes: /healthz /readyz /whoami /metrics(capability)                                                     │
 │ ToolAuthorizationMiddleware: JSON-RPC tools/call ──► policy.authorize(identity, tool)    deny ──► 403 + audit    │
 │ MCP SDK app: Host check (DNS rebinding) ──► session ──► McpToolGuard (re-check, filter tools/list, time, audit) │
 │ tools: search_docs │ rag_answer │ audit_status   ──► HybridRetriever (BM25 + embeddings ──► RRF ──► rerank)       │
 │                                                  ──► answer: extractive, or LLM only if grounded                 │
 │ egress audit hook (process-wide) ──► blocked + audited          AuditLog ──► logs/audit.jsonl (+ stdout mirror) │
 └───────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Dependencies are built once per app in `Services.build(settings)`: policy, audit log, metrics, retriever, identity resolver and LLM. Tests build isolated apps with their own audit files, and nothing is a module global except the process-wide egress hook.

## 3. One request, traced end to end

Command: `python -m agents.orchestrator "How do workloads reach KMS without internet egress?"` (identity `research-agent`, no LLM).

1. **The agent starts a run.** `agents/orchestrator.py` `Agent.run` creates a trace id and an `httpx2.AsyncClient` (`mtls_http_client`). The client's SSL context trusts only `certs/ca.crt`, requires TLS 1.2+, and loads `certs/research-agent.crt/.key`. Every request carries `traceparent: 00-<trace_id>-<span>-01`.
2. **TLS handshake.** uvicorn was started with `server_ssl_kwargs` (`mcp_server/tls.py`): `ssl_cert_reqs=CERT_REQUIRED` and `ssl_ca_certs=ca.crt`. The client checks the server cert (SAN `localhost`). The server demands and verifies the client cert. No cert, or a cert from another CA, fails here, before any HTTP is read.
3. **The certificate reaches the app.** `MtlsH11Protocol.connection_made` reads `ssl_object.getpeercert(binary_form=True)` and wraps the app so that every request on this connection gets `scope["extensions"]["tls"]["client_cert_chain"]`.
4. **Trace and metrics.** `TraceMiddleware` (`observability.py`) continues the agent's trace, stores it in a contextvar and in `scope["state"]`, and later adds `traceparent` to the response and records the `mcp_http_requests_total` and latency metrics.
5. **Identity.** `ClientIdentityMiddleware` (`authz.py`) calls `TlsIdentityResolver.resolve`, which builds `ClientIdentity(common_name="research-agent", uri_sans=("spiffe://govcloud-mcp.local/agent/research-agent",), fingerprint_sha256=...)`. Without one, the request gets a 401.
6. **Discovery.** The MCP client sends `initialize`, then `tools/list`. The request passes FastAPI routing to the mounted MCP app. `McpToolGuard._filter_tools` removes every tool that `policy.allowed_tools(identity)` does not grant, so this agent sees `search_docs` and `rag_answer` only.
7. **Plan.** `FallbackPlanner` has no LLM, so `KeywordPlanner` returns `Plan(steps=[s1 search_docs, s2 rag_answer], planner="keyword")`, and `validate_plan` checks it against the catalog's input schemas. With an LLM, `LLMPlanner` sends the catalog and the plan JSON schema and parses the reply into the same `Plan` type.
8. **Call s1.** `Executor._run_step` calls `session.call_tool` under `asyncio.wait_for`. On the server:
   - `ToolAuthorizationMiddleware` reads the body (size-capped), finds `tools/call` for `search_docs`, and `Policy.authorize` returns "granted".
   - The SDK checks the Host header and session, then runs `McpToolGuard`. It re-checks the policy, re-binds the trace context, times the call, and lets the tool run. `search_docs` runs `HybridRetriever.search` in a worker thread: BM25 ranks, cosine ranks, RRF, then coverage rerank.
   - After the call, the guard writes the audit record `{seq, event: tool_call, decision: allow, principal, cert_fingerprint, args_digest (HMAC), latency_ms, trace_id, prev_hash, hash}` under an exclusive `flock`.
9. **Validate s1.** The executor checks `structured_content` against the tool's published output schema, then `verify("search_docs")` requires at least one hit.
10. **Call s2.** `rag_answer` retrieves again and calls `generate_answer`. With no LLM, the answer is extractive: the best sentences are kept in source order and tagged `[n]`. `check_grounding` produces the grounding report. The executor validates the schema, and the verifier requires citations, only retrieved ids, and every sentence cited.
11. **Result.** `AgentRun` prints the plan, the per-step status, attempts and latency, and the answer with chunk ids. `logs/audit.jsonl` now has two records carrying this run's `trace_id`, and `python -m mcp_server.audit_cli verify logs/audit.jsonl` prints `OK`.

**The same run as `readonly-agent`:** step 6 returns only `search_docs`, so the plan never includes `rag_answer`. If something sends `tools/call rag_answer` anyway (for example, a hallucinating client or a raw HTTP request), step 8 answers **HTTP 403** with JSON-RPC error `-32003`. The audit log records `decision: deny, detail: tool_not_granted`, and `mcp_authz_denied_total{reason="tool_not_granted"}` goes up. This is `test_valid_cert_but_unauthorized_tool_gets_403_and_is_audited`.

**If a tool tries to call out:** `test_outbound_call_from_a_tool_is_blocked_and_audited` points the answer LLM at `203.0.113.10`. The audit hook raises `EgressBlocked` in `getaddrinfo`/`connect`, `on_block` writes `{event: egress, decision: blocked, trace_id}`, `OllamaProvider` turns that into `LLMUnavailable`, and the answer falls back to extractive. The run still succeeds, and the attempt is on record.

## 4. Tradeoffs and known limits

- **Certificate identity instead of tokens.** It removes shared secrets and binds identity to key possession. The cost is that per-call scopes can't change without re-issuing certs or editing the policy, and revocation depends on short cert lifetimes (7 days in dev, hours in production). Neither uvicorn nor API Gateway mTLS checks OCSP/CRL by itself. A Lambda authorizer or a proxy such as Envoy would be needed for that.
- **Two authorization checks.** The ASGI gate gives a real 403 before any SDK work. The SDK middleware is defense in depth and handles `tools/list` filtering. Both call the same `Policy`, so they can't disagree. The gate parses JSON-RPC itself (bounded body, batch-aware).
- **Gateway mode trusts a header.** It is safe only because API Gateway *overwrites* the header and the app accepts it only from the ingress subnets, while tasks live in different subnets behind an SG that admits only the ALB. Misconfiguring the CIDRs would be serious, so the identity-rejected alarm exists.
- **Egress guard limits.** It is a tripwire, not a sandbox. It cannot see native extensions that open sockets directly, other processes, or traffic tunneled through an *allowed* proxy. The network controls (internal Docker network, no IGW/NAT in AWS) are the primary control. Audit hooks cannot be removed, so tests swap the active policy instead.
- **Audit chain.** It is tamper-evident, not tamper-proof. A writer with file access can rewrite everything. The anchor (`audit_cli head`) has to be stored somewhere the writer can't modify, such as CloudWatch or S3 Object Lock. There is one chain per process or file. In ECS each task has its own local chain, and the durable, immutable copy is the CloudWatch → S3 Object Lock archive. A single central chain would need a single writer (a queue plus a sequencer) or a ledger database.
- **Hashing embedder.** It is deterministic and free, but it captures surface form (character n-grams), not meaning. With MiniLM, dense retrieval alone was best on the eval (R@3 0.969). The lexical coverage reranker cost one case in hybrid mode. The next steps are a cross-encoder reranker and a larger, independently labeled eval. With 32 cases, one case moves R@3 by 0.031.
- **Extractive by default.** Extractive answers can't hallucinate, but they can read choppily. The LLM path is accepted only when grounded, and grounding uses a lexical-overlap proxy, not an entailment check. An LLM judge validated against human labels would be the next step.
- **Single process by default.** Retrieval runs in threads and the index lives in memory. Scaling out would mean OpenSearch (BM25 + kNN) inside the VPC, and a per-task audit chain plus the central archive.
- **Terraform is unapplied.** CI validates it and tests assert its invariants, but some details can only be proven by an apply: API Gateway private-integration TLS trust toward a private-CA ALB certificate, and GovCloud service availability for every resource.

## 5. How to explain this in an interview

**In one breath:** "It's a tool server for AI agents, built so it could run where data can't leave and every action has to be accountable. Agents connect with a certificate, the certificate decides which tools they get, nothing can call out, and every decision lands in a log that shows tampering."

**The two-minute version:**

1. *Who can connect.* "Every connection is mutual TLS against a private CA. No certificate, or a certificate from another CA, fails in the handshake before my code runs. I tested that, and I checked that the test fails if I weaken the setting. My first version got this wrong, because uvicorn doesn't require client certs unless you tell it to."
2. *Who they are.* "uvicorn verifies the certificate but doesn't tell the app which one it was, so I fill in the standard ASGI TLS extension myself. The certificate's name and SPIFFE ID become the identity. There are no API keys to leak."
3. *What they may do.* "A policy file grants each identity exact tools. If you ask for anything else you get a 403, the reason goes to the audit log rather than back to the caller, and you never see the tool in discovery. An AP agent could draft but not post, which is the same idea as segregation of duties in a ledger."
4. *The agent.* "A local LLM writes a plan as typed JSON. I validate it against the tools that identity can see, give the model one chance to fix it, and otherwise fall back to deterministic rules. The executor has timeouts and retries, but it only retries read-only or idempotent tools. You never want a retry to post a journal entry twice."
5. *Answers.* "Retrieval is hybrid: keyword plus embeddings, fused by rank, then reranked. Answers cite chunk ids. The server rejects a model answer that isn't supported by what it cited and uses a verbatim, cited answer instead. Running a real model is how I found that rule was needed."
6. *Zero egress.* "In AWS the network has no route out. Inside the process, a Python audit hook refuses any connection, DNS lookup or subprocess that isn't allowlisted, and logs it. It's defense in depth, not a sandbox."
7. *Audit.* "Every decision is one JSON line that includes the previous line's hash and a sequence number. Edit, delete or reorder a line and the verifier points to it. Deleting the newest lines is caught by comparing against a head hash stored somewhere else. In AWS that's CloudWatch and S3 Object Lock. Arguments are stored as keyed hashes, so the log proves what was asked without holding the data."
8. *Ops.* "One trace id runs from the agent's run to the server logs to the audit rows. Prometheus metrics and CloudWatch alarms watch the security signals: denials, egress blocks, and requests that arrive without an identity."

**What not to over-claim:**

- The Terraform has **never been applied**. Say "designed and validated as code".
- The default embedder is a hashing embedder. The real model (MiniLM) is optional, and you've run it locally.
- The retrieval numbers come from a small eval set you wrote yourself.
- The egress guard is defense in depth, not isolation.
- The audit log is tamper-*evident*.

**Likely follow-ups, short answers:**

- *Why not tokens too?* "Two credentials that aren't bound together are a bug. I'd rather have one strong identity tied to key possession. If I needed per-request scopes I'd use certificate-bound tokens (RFC 8705)."
- *Why RRF?* "BM25 scores and cosine similarities aren't on the same scale. RRF uses only ranks, so it needs no calibration."
- *How would this handle many replicas?* "Each task keeps its own chain and the durable copy is the archive. For one global chain I'd put a single sequencer in front of the log, or use a ledger database."
- *What about ledger agents in accounting software?* "The same pattern: separate draft and post permissions, validate debits = credits and an open period in code before any write, use idempotency keys, record every action in an append-only trail with a trace id, and require a human for posting."

## 6. Verification done for this upgrade

- `pytest`: 103 tests pass. That includes the optional MiniLM test, which is skipped when the model isn't provisioned. The suite covers unit tests, end-to-end tests over real mTLS with the real MCP client, and Terraform policy checks. `ruff check` and `ruff format --check` are clean.
- Manual mutation check: with `CERT_OPTIONAL`, the no-certificate handshake test fails, as it should.
- Live runs: the server (`run_server.py`) with the agent CLI as each identity, the audit CLI verify, and the LLM planner and answerer against a local `llama3.2` through Ollama.
- `terraform` is not installed on the development machine, so `fmt`/`validate` were **not run locally**. CI runs both, and `tests/test_infra.py` parses the HCL and asserts the invariants. Nothing was planned, applied or deployed.
- Docker could not be exercised locally (no daemon access). CI builds the image and smoke-tests the server and agent on an internal Docker network.
