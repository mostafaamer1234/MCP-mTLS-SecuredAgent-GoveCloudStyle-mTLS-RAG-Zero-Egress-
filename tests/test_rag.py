"""Ingestion, hybrid retrieval, fusion, grounded answers, and a pinned retrieval evaluation."""

from __future__ import annotations

import asyncio

import numpy as np
import pytest

from eval.run_retrieval_eval import evaluate, load_cases
from llm_providers import FakeLLM, LLMUnavailable
from mcp_server.rag import (
    HashingEmbedder,
    HybridRetriever,
    build_embedder,
    check_grounding,
    cited_ids,
    extractive_answer,
    generate_answer,
    load_corpus,
    reciprocal_rank_fusion,
)
from mcp_server.rag.documents import Section, chunk_section
from tests.conftest import ROOT


@pytest.fixture(scope="module")
def retriever() -> HybridRetriever:
    return HybridRetriever(load_corpus(ROOT / "corpus"), HashingEmbedder())


def test_chunk_ids_are_stable_and_unique():
    a, b = load_corpus(ROOT / "corpus"), load_corpus(ROOT / "corpus")
    assert [c.chunk_id for c in a] == [c.chunk_id for c in b]
    assert len({c.chunk_id for c in a}) == len(a)
    assert all(len(c.checksum) == 16 for c in a)


def test_long_sections_are_windowed_on_sentence_boundaries_with_overlap():
    sentences = [f"Sentence number {i} talks about topic {i}." for i in range(30)]
    windows = chunk_section(Section("doc.md", "Title", " ".join(sentences)), max_words=40)
    assert len(windows) > 1
    assert all(text.endswith(".") for _, text in windows)
    assert windows[0][1].split(". ")[-1] in windows[1][1]  # one-sentence overlap


def test_load_corpus_rejects_empty_directory(tmp_path):
    with pytest.raises(ValueError):
        load_corpus(tmp_path)


def test_hashing_embedder_is_deterministic_normalised_and_morphology_aware():
    emb = HashingEmbedder()
    v = emb.embed(["revocation of certificates", "revoking certs", "debits and credits"])
    assert np.allclose(np.linalg.norm(v, axis=1), 1.0, atol=1e-5)
    assert np.array_equal(v, emb.embed(["revocation of certificates", "revoking certs", "debits and credits"]))
    assert v[0] @ v[1] > v[0] @ v[2]  # shares character n-grams, no whole words


def test_unknown_or_missing_model_falls_back_to_hashing(tmp_path):
    assert build_embedder("sentence-transformers", str(tmp_path / "missing")).name.startswith("hashing")
    with pytest.raises(ValueError):
        build_embedder("openai")


def test_rrf_rewards_agreement_between_rankers():
    fused = reciprocal_rank_fusion([[1, 2, 3], [2, 1, 4]])
    assert fused[1] == fused[2] > fused[3] > 0
    assert set(fused) == {1, 2, 3, 4}


def test_hybrid_hits_explain_their_ranks(retriever):
    hits = retriever.search("NAT gateway internet gateway private subnets", top_k=3)
    assert hits[0].chunk.chunk_id == "zero-egress/what-zero-egress-means#1"
    assert hits[0].lexical_rank == 1 and hits[0].dense_rank is not None
    assert [h.score for h in hits] == sorted((h.score for h in hits), reverse=True)


def test_stopword_only_query_returns_nothing(retriever):
    assert retriever.search("what is the", top_k=4) == []


def test_hybrid_beats_bm25_on_the_eval_set(retriever):
    """Pinned so a retrieval change cannot silently regress. Small, self-authored set: a guard, not a benchmark."""
    cases = load_cases()
    bm25, hybrid = evaluate(retriever, cases, "bm25"), evaluate(retriever, cases, "hybrid")
    assert hybrid.recall_at_3 >= bm25.recall_at_3 and hybrid.mrr >= bm25.mrr
    assert hybrid.recall_at_3 >= 0.9
    lexical = evaluate(retriever, cases, "hybrid", "lexical")
    assert lexical.recall_at_1 == 1.0  # fusion must not lose exact-term matches


def test_extractive_answer_cites_only_retrieved_sources(retriever):
    q = "how are private keys removed from git history"
    hits = retriever.search(q)
    text = extractive_answer(q, hits)
    assert cited_ids(text) and cited_ids(text) <= set(range(1, len(hits) + 1))
    assert check_grounding(text, hits).grounded


def test_grounding_check_flags_bad_answers(retriever):
    hits = retriever.search("NAT gateway")
    assert check_grounding("Use VPC endpoints [9].", hits).unknown_citations == [9]
    assert check_grounding("Use VPC endpoints.", hits).uncited_sentences == 1
    weak = check_grounding("Quarterly revenue grew forty percent in Europe [1].", hits)
    assert weak.weakly_supported == [1] and not weak.grounded


def test_llm_answer_and_fallback(retriever):
    q = "How do workloads reach KMS?"
    hits = retriever.search(q)
    supported = f"{hits[0].chunk.text.split('. ')[0]} [1]."  # paraphrase-free, so it is supported by source 1
    text, gen = asyncio.run(generate_answer(q, hits, FakeLLM([supported])))
    assert gen == "fake" and text == supported
    text, gen = asyncio.run(generate_answer(q, hits, FakeLLM([LLMUnavailable("down")])))
    assert gen == "extractive (llm unavailable)" and cited_ids(text)
    text, gen = asyncio.run(generate_answer(q, hits, FakeLLM(["KMS is reached privately. Trust me."])))  # no citations
    assert gen == "extractive (llm answer failed grounding)" and check_grounding(text, hits).grounded
    assert asyncio.run(generate_answer(q, [], None))[1] == "none"


LOCAL_MODEL = ROOT / "models" / "all-MiniLM-L6-v2"


@pytest.mark.skipif(not LOCAL_MODEL.is_dir(), reason="local embedding model not provisioned (scripts/fetch_embedding_model.py)")
def test_local_sentence_transformer_loads_and_runs_with_egress_blocked():
    pytest.importorskip("sentence_transformers")
    from mcp_server import egress

    # Load and query the real model with the zero-egress guard active: any attempt to reach
    # the Hub (or anywhere else) would raise EgressBlocked and fail this test.
    with egress.guard(egress.EgressPolicy.from_allowlist([])) as policy:
        embedder = build_embedder("sentence-transformers", str(LOCAL_MODEL))
        retriever = HybridRetriever(load_corpus(ROOT / "corpus"), embedder)
        cases = load_cases()
        dense, bm25, hybrid = (evaluate(retriever, cases, m) for m in ("dense", "bm25", "hybrid"))
    assert embedder.name.startswith("st:") and not policy.blocked
    assert hybrid.recall_at_3 >= bm25.recall_at_3 and dense.recall_at_3 >= 0.9
