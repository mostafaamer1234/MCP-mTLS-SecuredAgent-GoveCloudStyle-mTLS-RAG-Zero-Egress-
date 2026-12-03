"""Offline retrieval-augmented generation: ingestion, hybrid retrieval, grounded answers."""

from .answer import Grounding, check_grounding, cited_ids, extractive_answer, generate_answer
from .documents import Chunk, load_corpus, tokenize
from .embeddings import Embedder, HashingEmbedder, build_embedder
from .retriever import CoverageReranker, Hit, HybridRetriever, reciprocal_rank_fusion

__all__ = [
    "Chunk",
    "CoverageReranker",
    "Embedder",
    "Grounding",
    "HashingEmbedder",
    "Hit",
    "HybridRetriever",
    "build_embedder",
    "check_grounding",
    "cited_ids",
    "extractive_answer",
    "generate_answer",
    "load_corpus",
    "reciprocal_rank_fusion",
    "tokenize",
]
