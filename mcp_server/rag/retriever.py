"""Hybrid retrieval: BM25 + dense embeddings, fused with Reciprocal Rank Fusion, then reranked.

Pipeline for one query:

1. Lexical: BM25 over `section + text` (exact technical terms: "NAT gateway", "KMS").
2. Dense: cosine similarity between the query embedding and every chunk embedding
   (paraphrases and morphology: "outbound internet" ~ "egress").
3. Fusion: Reciprocal Rank Fusion, score = sum over lists of 1 / (k + rank). RRF uses only
   ranks, so it needs no calibration between BM25 scores (unbounded) and cosines ([-1, 1]).
4. Rerank: a query-document interaction score (share of query terms the chunk covers,
   with its section title counting) combined with the fused score. This promotes chunks
   that answer the whole question over chunks that match one rare word many times.

Every hit keeps its per-stage scores and ranks, so a result can be explained ("ranked 1st
lexically, 3rd semantically") and the stages can be evaluated separately (eval/).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

import numpy as np
from rank_bm25 import BM25Okapi

from .documents import Chunk, tokenize
from .embeddings import Embedder

Mode = Literal["hybrid", "bm25", "dense"]
RRF_K = 60


@dataclass(frozen=True)
class Hit:
    chunk: Chunk
    score: float
    bm25: float
    dense: float
    lexical_rank: int | None
    dense_rank: int | None


class Reranker(Protocol):
    name: str

    def rerank(self, query: str, hits: list[Hit]) -> list[Hit]: ...


class CoverageReranker:
    """final = fused_score_normalised * (1 - weight) + coverage * weight."""

    name = "coverage"

    def __init__(self, weight: float = 0.35):
        self.weight = weight

    def rerank(self, query: str, hits: list[Hit]) -> list[Hit]:
        terms = set(tokenize(query))
        if not hits or not terms:
            return hits
        top = max(h.score for h in hits) or 1.0
        rescored = []
        for h in hits:
            doc_terms = set(tokenize(h.chunk.text)) | set(tokenize(h.chunk.section))
            coverage = len(terms & doc_terms) / len(terms)
            final = (1 - self.weight) * (h.score / top) + self.weight * coverage
            rescored.append(Hit(h.chunk, round(final, 6), h.bm25, h.dense, h.lexical_rank, h.dense_rank))
        return sorted(rescored, key=lambda h: h.score, reverse=True)


def reciprocal_rank_fusion(rankings: list[list[int]], k: int = RRF_K) -> dict[int, float]:
    fused: dict[int, float] = {}
    for ranking in rankings:
        for rank, idx in enumerate(ranking, start=1):
            fused[idx] = fused.get(idx, 0.0) + 1.0 / (k + rank)
    return fused


class HybridRetriever:
    def __init__(
        self,
        chunks: list[Chunk],
        embedder: Embedder,
        reranker: Reranker | None = None,
        *,
        candidates: int = 20,
        min_dense: float = 0.05,
    ):
        if not chunks:
            raise ValueError("cannot index an empty corpus")
        self.chunks = chunks
        self.embedder = embedder
        self.reranker = reranker or CoverageReranker()
        self.candidates = candidates
        self.min_dense = min_dense  # below this a dense-only match is treated as noise
        self._bm25 = BM25Okapi([tokenize(f"{c.section} {c.text}") for c in chunks])
        self._matrix = embedder.embed([f"{c.section}. {c.text}" for c in chunks])

    @property
    def size(self) -> int:
        return len(self.chunks)

    def search(self, query: str, top_k: int = 4, mode: Mode = "hybrid") -> list[Hit]:
        terms = tokenize(query)
        if not terms or top_k <= 0:
            return []
        bm25 = np.asarray(self._bm25.get_scores(terms), dtype=np.float64)
        dense = self._matrix @ self.embedder.embed([query])[0]

        lexical = [int(i) for i in np.argsort(-bm25, kind="stable") if bm25[i] > 0][: self.candidates]
        semantic = [int(i) for i in np.argsort(-dense, kind="stable") if dense[i] >= self.min_dense][: self.candidates]
        lex_rank = {idx: r for r, idx in enumerate(lexical, start=1)}
        sem_rank = {idx: r for r, idx in enumerate(semantic, start=1)}

        if mode == "bm25":
            scored = {i: float(bm25[i]) for i in lexical}
        elif mode == "dense":
            scored = {i: float(dense[i]) for i in semantic}
        else:
            scored = reciprocal_rank_fusion([lexical, semantic])

        hits = [
            Hit(self.chunks[i], s, round(float(bm25[i]), 4), round(float(dense[i]), 4), lex_rank.get(i), sem_rank.get(i))
            for i, s in sorted(scored.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        if mode == "hybrid":
            hits = self.reranker.rerank(query, hits)
        return hits[:top_k]
