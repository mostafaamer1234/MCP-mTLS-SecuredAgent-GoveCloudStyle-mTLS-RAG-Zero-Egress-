"""The MCP tool server: three read-only tools with typed (Pydantic) output schemas.

Security does not live here. Identity, authorization and auditing are applied around
every tool by `authz.py` (ASGI layer + `McpToolGuard` SDK middleware), so a tool cannot
forget a check. Tools receive their dependencies through `Services` and do blocking work
(retrieval, file reads) in a worker thread so one slow call never stalls the event loop.
"""

from __future__ import annotations

from typing import Any

import anyio
from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations
from pydantic import BaseModel, Field

from .audit import verify_chain
from .authz import McpToolGuard
from .rag import check_grounding, generate_answer
from .services import Services

READ_ONLY = ToolAnnotations(read_only_hint=True, idempotent_hint=True, destructive_hint=False, open_world_hint=False)


class Citation(BaseModel):
    id: int = Field(description="Number used in the answer text, e.g. [1]")
    chunk_id: str = Field(description="Stable id of the indexed chunk")
    source: str
    section: str
    checksum: str = Field(description="First 16 hex chars of SHA-256 of the chunk text")
    score: float
    bm25: float
    dense: float


class SearchResult(BaseModel):
    query: str
    retriever: str = Field(description="Embedder and reranker used")
    hits: list[Citation]
    snippets: list[str]


class GroundingReport(BaseModel):
    grounded: bool
    cited: list[int]
    unknown_citations: list[int]
    uncited_sentences: int
    weakly_supported: list[int]


class GroundedAnswer(BaseModel):
    query: str
    answer: str
    generator: str = Field(description="'extractive', 'llm:<model>', 'extractive (llm unavailable)' or 'none'")
    citations: list[Citation]
    grounding: GroundingReport


class AuditStatus(BaseModel):
    chain_ok: bool
    records: int
    broken_at: int | None
    reason: str | None
    head_seq: int | None
    head_hash: str | None
    recent: list[dict[str, Any]]


def _citations(hits: list[Any]) -> list[Citation]:
    return [
        Citation(
            id=i,
            chunk_id=h.chunk.chunk_id,
            source=h.chunk.source,
            section=h.chunk.section,
            checksum=h.chunk.checksum,
            score=round(h.score, 4),
            bm25=h.bm25,
            dense=h.dense,
        )
        for i, h in enumerate(hits, 1)
    ]


def build_mcp_server(services: Services) -> MCPServer:
    mcp = MCPServer(
        name="govcloud-mcp-agent",
        instructions="Grounded answers over an internal compliance corpus. Every call is authorized by client certificate and audited.",
        middleware=[McpToolGuard(services.policy, services.audit, services.metrics)],
    )
    retriever = services.retriever

    @mcp.tool(description="Hybrid (BM25 + embedding) search over the internal corpus; returns ranked passages with chunk ids.", annotations=READ_ONLY)
    async def search_docs(query: str, top_k: int = 4) -> SearchResult:
        hits = await anyio.to_thread.run_sync(lambda: retriever.search(query, top_k=max(1, min(top_k, 10))))
        return SearchResult(query=query, retriever=services.retriever_name, hits=_citations(hits), snippets=[h.chunk.text for h in hits])

    @mcp.tool(description="Answer a question using only retrieved passages; every sentence cites a numbered source.", annotations=READ_ONLY)
    async def rag_answer(query: str, top_k: int = 4) -> GroundedAnswer:
        hits = await anyio.to_thread.run_sync(lambda: retriever.search(query, top_k=max(1, min(top_k, 8))))
        text, generator = await generate_answer(query, hits, services.llm)
        g = check_grounding(text, hits)
        return GroundedAnswer(
            query=query,
            answer=text,
            generator=generator,
            citations=_citations(hits),
            grounding=GroundingReport(
                grounded=g.grounded,
                cited=g.cited,
                unknown_citations=g.unknown_citations,
                uncited_sentences=g.uncited_sentences,
                weakly_supported=g.weakly_supported,
            ),
        )

    @mcp.tool(description="Verify the audit log hash chain and return the most recent records.", annotations=READ_ONLY)
    async def audit_status(recent: int = 10) -> AuditStatus:
        report = await anyio.to_thread.run_sync(verify_chain, services.audit.path)
        tail = await anyio.to_thread.run_sync(services.audit.tail, max(0, min(recent, 100)))
        return AuditStatus(
            chain_ok=report.ok,
            records=report.records,
            broken_at=report.broken_at,
            reason=report.reason,
            head_seq=report.head.seq if report.head else None,
            head_hash=report.head.hash if report.head else None,
            recent=tail,
        )

    return mcp
