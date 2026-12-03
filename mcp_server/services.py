"""Dependency container: everything the app needs, built once from `Settings`.

Keeping construction here (not in module globals) means tests can build an isolated app
with its own audit file, policy and fake LLM, and nothing leaks between them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from llm_providers import LLMProvider, OllamaProvider

from . import egress
from .audit import AuditLog
from .identity import GatewayHeaderIdentityResolver, IdentityResolver, TlsIdentityResolver
from .observability import Metrics, current_trace
from .policy import Policy
from .rag import HybridRetriever, build_embedder, load_corpus
from .settings import Settings

log = logging.getLogger("govmcp.services")


@dataclass
class Services:
    settings: Settings
    policy: Policy
    audit: AuditLog
    metrics: Metrics
    retriever: HybridRetriever
    resolver: IdentityResolver
    llm: LLMProvider | None
    egress_policy: egress.EgressPolicy | None = None

    @property
    def retriever_name(self) -> str:
        return f"hybrid(bm25+{self.retriever.embedder.name}, rrf, {self.retriever.reranker.name})"

    @classmethod
    def build(cls, settings: Settings, *, llm: LLMProvider | None = None) -> Services:
        metrics = Metrics()
        audit = AuditLog(
            settings.audit_log,
            hmac_key=settings.audit_hmac_key.encode() if settings.audit_hmac_key else None,
            fsync=settings.audit_fsync,
            mirror=logging.getLogger("govmcp.audit") if settings.audit_stdout else None,
        )
        if not settings.audit_hmac_key:
            log.warning("AUDIT_HMAC_KEY is not set: argument digests are plain SHA-256 and can be dictionary-tested")
        policy = Policy.load(settings.policy_file)
        chunks = load_corpus(settings.corpus_dir, max_words=settings.chunk_max_words)
        retriever = HybridRetriever(chunks, build_embedder(settings.embedder, settings.embedding_model_path))
        metrics.retrieval_chunks.set(retriever.size)

        resolver: IdentityResolver
        if settings.identity_source == "gateway":
            resolver = GatewayHeaderIdentityResolver(settings.gateway_subject_header, settings.trusted_proxy_cidrs, settings.gateway_serial_header)
        else:
            resolver = TlsIdentityResolver()

        if llm is None and settings.ollama_url:
            llm = OllamaProvider(settings.ollama_url, settings.ollama_model, timeout=settings.llm_timeout_s)
        return cls(settings, policy, audit, metrics, retriever, resolver, llm)

    def install_egress_guard(self) -> egress.EgressPolicy | None:
        """Activate the process-wide zero-egress guard; returns the previous policy for restore()."""
        if not self.settings.zero_egress:
            log.warning("ZERO_EGRESS is off: outbound connections are not restricted in-process")
            return egress.active_policy()

        def on_block(kind: str, target: str) -> None:
            trace = current_trace.get()
            self.audit.record(event="egress", decision="blocked", detail=f"{kind} {target}", trace_id=trace.trace_id if trace else None)
            self.metrics.egress_blocked.labels(kind).inc()
            self.metrics.audit_records.labels("egress", "blocked").inc()
            log.warning("egress blocked", extra={"kind": kind, "target": target})

        self.egress_policy = egress.EgressPolicy.from_allowlist(
            self.settings.egress_allowlist, block_subprocess=self.settings.egress_block_subprocess, on_block=on_block
        )
        return egress.install(self.egress_policy)
