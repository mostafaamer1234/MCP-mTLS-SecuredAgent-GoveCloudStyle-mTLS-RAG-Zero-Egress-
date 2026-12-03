# GovCloud-Style MCP Agent Platform

![CI](https://github.com/mostafaamer1234/govcloud-mcp-agent/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A security-first **Model Context Protocol (MCP) tool server** on **FastAPI**, built for environments where data may not leave the network and every action must be accountable.

- **Mutual TLS, identity from the certificate.** The handshake requires a client certificate from a private CA. The certificate's CN and SPIFFE URI SAN select the caller's principal. There are no shared secrets.
- **Least privilege per tool.** A policy file grants each identity exact tools. Anything else gets **HTTP 403** and an audit record, and is hidden from `tools/list`.
- **Agent orchestrator.** An LLM planner (local Ollama, or a fake for tests) produces a typed, schema-validated plan. A deterministic keyword planner is the fallback. The executor has timeouts, retries for idempotent tools only, a step limit, and output-schema checks.
- **Offline RAG.** Ingestion and chunking, hybrid BM25 + embedding retrieval, Reciprocal Rank Fusion, reranking, citations with chunk ids, and a grounding check. It is pinned by a retrieval eval.
- **Zero egress.** A Python audit hook blocks outbound connects, UDP, DNS and subprocesses that are not allowlisted, and audits each one. Docker runs on an internal-only network. The Terraform VPC has no internet gateway and no NAT gateway.
- **Compliance-grade audit log.** Append-only JSONL with sequence numbers and a hash chain. Arguments are stored as HMAC digests, and writes are safe with several processes. A verifier CLI detects edits, deletions, reordering and, given an external anchor, truncation.
- **Observability.** W3C trace context runs from the agent to the server logs and the audit records. Logs are structured JSON, and Prometheus metrics are at `/metrics`.
- **AWS GovCloud mapping as Terraform.** It covers API Gateway mTLS with an S3 trust store, ACM Private CA, ECS Fargate, VPC endpoints with no NAT, and CloudWatch metric filters and alarms. Audit records are archived to S3 Object Lock. The stack is checked by tests and CI and **has never been applied**.

**Browser demo:** [govcloud-mcp-agent.vercel.app](https://govcloud-mcp-agent.vercel.app) is a JavaScript port of the pipeline. A web page cannot present a client certificate, so it uses a stand-in token per identity. The real server takes identity only from the certificate.

See **[UPGRADE.md](UPGRADE.md)** for what changed in v2, a full request trace, the tradeoffs, and how to explain the design.

## Architecture

```mermaid
flowchart LR
  subgraph Agent["agents/ (client)"]
    PL[Planner<br/>LLM -> typed Plan<br/>keyword fallback] --> EX[Executor<br/>timeouts, retries,<br/>max steps, schema checks]
    EX --> VF[Verifier<br/>citations, chain]
  end
  EX -- "TLS 1.2+ with client cert<br/>traceparent header<br/>MCP JSON-RPC (Streamable HTTP)" --> TLS
  subgraph Server["mcp_server/ (FastAPI app under uvicorn)"]
    TLS[uvicorn TLS<br/>CERT_REQUIRED, private CA<br/>peer cert -> ASGI TLS ext] --> TR[TraceMiddleware<br/>trace id, metrics, JSON logs]
    TR --> ID[ClientIdentityMiddleware<br/>cert -> ClientIdentity, else 401]
    ID --> R{FastAPI routes}
    R --> OPS["/healthz /readyz /whoami /metrics"]
    R --> GATE[ToolAuthorizationMiddleware<br/>tools/call not granted -> 403 + audit]
    GATE --> SDK[MCP SDK app<br/>DNS-rebinding check]
    SDK --> GUARD[McpToolGuard<br/>re-check, filter tools/list,<br/>time + audit]
    GUARD --> T1[search_docs] & T2[rag_answer] & T3[audit_status]
    T1 & T2 --> RAG[Hybrid retriever<br/>BM25 + embeddings, RRF, rerank]
    T2 --> GEN[Extractive answer, or local LLM<br/>only if grounded]
    GUARD --> AUD[(audit.jsonl<br/>hash chain)]
    EG[Egress guard<br/>audit hook] -. blocks + audits .-> AUD
  end
```

The same app runs in AWS behind API Gateway mTLS (`IDENTITY_SOURCE=gateway`):

```
agent --mTLS--> API Gateway (custom domain, trust store = Private CA root, throttling)
                 | overwrites x-client-cert-subject / -serial with the verified values
                 v
               VPC link -> internal ALB (TLS, private-CA cert) -> ECS Fargate task (read-only, non-root)
                                                                   | egress: VPC endpoints only
                                                                   v
                                         CloudWatch Logs -> metric filters/alarms; Firehose -> S3 Object Lock
```

## Quick start

```bash
make install        # .venv + package with dev tools
make certs          # throwaway dev CA, server cert, one client cert per identity (git-ignored)
make run            # https://localhost:8443, client certificate required

# in another terminal
make agent          # research-agent: search + grounded answer
make agent-readonly # readonly-agent: can only search
make agent-auditor  # auditor: verifies the audit chain
make audit-verify   # independent chain check from the command line
```

Real output (no LLM configured, so the keyword planner and the extractive answerer run):

```text
$ python -m agents.orchestrator "How do workloads reach KMS without internet egress?"
trace_id=0107f93be79358c1d29faf145e7a04f5 identity=research-agent tools=['rag_answer', 'search_docs']
plan by keyword (fallback: no LLM configured): s1:search_docs -> s2:rag_answer
[s1 search_docs] OK attempts=1 4.97ms: 4 passages retrieved
[s2 rag_answer] OK attempts=1 5.52ms: grounded in zero-egress/what-zero-egress-means#1, zero-egress/reaching-aws-services-without-the-internet#1

$ python -m agents.orchestrator --identity readonly-agent "How are posted journal entries corrected?"
trace_id=600a654b... identity=readonly-agent tools=['search_docs']
plan by keyword (fallback: no LLM configured): s1:search_docs

$ python -m mcp_server.audit_cli verify logs/audit.jsonl
OK: 4 records, chain intact, head seq 4
```

With a local model (`ollama pull llama3.2`), the planner and the answers use it. Every answer still has to pass the grounding check:

```text
$ OLLAMA_URL=http://localhost:11434 python -m agents.orchestrator --planner llm "Can the agent that drafts a journal entry also approve it?"
plan by llm: s1:search_docs -> s2:rag_answer
[s2 rag_answer] OK attempts=1 332.93ms: grounded in ledger-controls/segregation-of-duties#1, ledger-controls/immutable-journal-entries#1
```

## Controls and their proofs

| Control | How it is enforced | Proven by |
|---|---|---|
| Only enrolled workloads connect | uvicorn `ssl_cert_reqs=CERT_REQUIRED` against the private CA | `test_client_without_certificate_is_rejected_in_handshake`, `test_certificate_from_wrong_ca_is_rejected_even_with_a_valid_name` |
| Identity comes from the certificate | `MtlsH11Protocol` puts the verified peer cert in the ASGI TLS extension; `ClientIdentity` reads the CN, URI SAN and fingerprint | `test_whoami_reports_the_certificate_identity`, `test_app_fails_closed_without_tls_identity` |
| Least privilege | `config/policy.yaml` grants exact tools per identity; a denial gets 403 plus an audit record; `tools/list` is filtered | `test_valid_cert_but_unauthorized_tool_gets_403_and_is_audited`, `test_tool_discovery_is_filtered_per_identity`, `test_enrolled_ca_but_unknown_identity_is_denied` |
| Zero egress | Audit hook on socket connect/sendto, DNS and subprocess events | `tests/test_egress.py`, `test_outbound_call_from_a_tool_is_blocked_and_audited` |
| Tamper-evident audit | seq + hash chain, flock appends, HMAC digests, external anchor | `tests/test_audit.py` (edit, forge, delete, reorder, insert, truncate, rewrite, 4 concurrent writers) |
| Grounded answers | Server-side `check_grounding` with extractive fallback; client-side verifier | `test_grounding_check_flags_bad_answers`, `test_verifier_requires_grounded_citations` |
| Safe agent execution | Typed plans validated against the catalog; retries only for idempotent tools; no retry on 403 | `tests/test_agent.py` |
| Infra invariants | No IGW/NAT, mTLS-only API, private tasks, encrypted logs, alarms, Object Lock | `tests/test_infra.py` |

I checked that the handshake test can fail: with `CERT_OPTIONAL`, `test_client_without_certificate_is_rejected_in_handshake` fails. The app's identity middleware would still answer 401 in that case, which is defense in depth.

## Tools

| Tool | Granted to | Returns |
|---|---|---|
| `search_docs(query, top_k=4)` | research-agent, readonly-agent | Ranked passages with chunk id, checksum, fused score, BM25 score and cosine |
| `rag_answer(query, top_k=4)` | research-agent | An answer whose sentences cite `[n]`, the citations (chunk ids), the generator, and a grounding report |
| `audit_status(recent=10)` | auditor | Chain verification, head `{seq, hash}`, recent records |

All three tools are annotated read-only and idempotent, and they publish Pydantic output schemas that the agent validates against.

## Retrieval quality

`make eval` scores 32 labeled queries (lexical, paraphrase and morphology cases) on the 8-document corpus:

| Embedder | Mode | R@1 | R@3 | MRR |
|---|---|---|---|---|
| (none) | BM25 | 0.812 | 0.844 | 0.834 |
| hashing (default, deterministic) | dense | 0.844 | 0.938 | 0.899 |
| hashing | hybrid (RRF + coverage rerank) | 0.812 | 0.906 | 0.873 |
| all-MiniLM-L6-v2 (local, `make model`) | dense | 0.906 | 0.969 | 0.944 |
| all-MiniLM-L6-v2 | hybrid | 0.844 | 0.906 | 0.885 |

This is a small set that I wrote myself. It guards against regressions and is not a benchmark. Tests pin hybrid ≥ BM25 and require exact-term queries to stay at R@1 = 1.0.

## Docker (internal-only network)

```bash
make certs
docker compose up --build -d
docker compose --profile agent run --rm agent "How do workloads reach KMS without internet egress?"
```

Every service sits on the `enclave` network (`internal: true`), so containers have no route to the internet and no ports are published. The agent runs inside the enclave. The image bakes in everything it needs, and the root filesystem is read-only with a non-root user. If the container cannot read the mounted dev keys, run `chmod 644 certs/*.key`. These are throwaway dev keys only.

## AWS GovCloud deployment (Terraform, not applied)

`infra/terraform/` maps each local control to a managed AWS control:

| Here | GovCloud (Terraform file) |
|---|---|
| `scripts/gen_certs.py` dev CA | AWS Private CA root with OCSP; it issues agent certs and the ALB cert (`pca.tf`) |
| uvicorn mTLS | API Gateway HTTP API mutual TLS on a custom domain, trust store in versioned S3, execute-api endpoint disabled, throttling (`apigw.tf`) |
| Identity from the TLS extension | API Gateway overwrites `x-client-cert-subject`/`-serial`; the app trusts them only from the ingress subnets (`IDENTITY_SOURCE=gateway`) |
| In-process egress guard | VPC with no IGW or NAT, endpoints for ECR, Logs, KMS, Secrets Manager and STS, task SGs that reach only endpoints, flow logs (`network.tf`, `endpoints.tf`) |
| Docker hardening | ECS Fargate: no public IP, read-only root FS, uid 10001, all capabilities dropped, immutable ECR tags (`ecs.tf`) |
| JSON logs and `/metrics` | CloudWatch log groups (KMS), metric filters for denials, egress blocks and missing identity, SNS alarms (`observability.tf`) |
| `audit.jsonl` and anchors | Audit records go to CloudWatch, then through Firehose to S3 with Object Lock (`observability.tf`) |

`make tf-validate` runs `terraform init -backend=false && terraform validate` (it never plans or applies), and CI does the same.

## Configuration

Every setting is an environment variable, documented in [`.env.example`](.env.example). The important ones are `IDENTITY_SOURCE`, `AUDIT_HMAC_KEY`, `EGRESS_ALLOWLIST`, `EMBEDDER`, `EMBEDDING_MODEL_PATH` and `OLLAMA_URL`.

## Threat model (summary)

- **No certificate, or one from another CA** (even with the right CN): the TLS handshake fails before any HTTP is read.
- **Enrolled certificate asking for a tool it was not granted**: HTTP 403 with a generic message. The reason is written to the audit log, and the denial counts toward a metric and alarm.
- **Certificate from the right CA whose identity is not in the policy**: it sees no tools, and every call is denied.
- **Prompt-injected tool or dependency that tries to call out**: the connect, DNS lookup or subprocess is refused in-process and audited. In AWS, the network has no route out anyway.
- **LLM that hallucinates tools, arguments or citations**: the plan is validated against the per-identity catalog, and an ungrounded answer is replaced by the extractive answer.
- **An insider who edits the audit log**: `verify` reports the first broken record. Truncation or a full rewrite is caught against an anchor stored outside the host.
- **Out of scope**: model jailbreak detection; revocation checks at the TLS terminator (the design relies on short-lived certificates; the AWS CA publishes OCSP, but API Gateway mTLS would need a Lambda authorizer to consult it); native extensions that open sockets without going through CPython's socket module.

## Project layout

```
mcp_server/   app.py (FastAPI), authz.py, identity.py, tls.py, policy.py, audit.py, audit_cli.py,
              egress.py, observability.py, server.py (MCP tools), services.py, settings.py,
              rag/ (documents, embeddings, retriever, answer)
agents/       plan.py, planner.py, executor.py, verifier.py, orchestrator.py
llm_providers/ provider interface: FakeLLM, OllamaProvider
eval/         retrieval eval set + runner
infra/        terraform/ (GovCloud mapping)
config/       policy.yaml (least-privilege grants by certificate identity)
corpus/       knowledge base (8 markdown documents)
scripts/      gen_certs.py, healthcheck.py, fetch_embedding_model.py, export_site.py
tests/        unit, end-to-end over real mTLS, infra policy checks
site/         static browser demo
```

## License

MIT
