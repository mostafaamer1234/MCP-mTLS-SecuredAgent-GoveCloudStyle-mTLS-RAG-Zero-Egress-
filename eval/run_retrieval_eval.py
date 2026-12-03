"""Retrieval evaluation: recall@k and MRR for BM25, dense and hybrid retrieval on eval/retrieval_qa.jsonl.

    python -m eval.run_retrieval_eval            # table
    python -m eval.run_retrieval_eval --json     # machine-readable

Each case lists the chunk ids that answer the query. "lexical" cases share words with the
answer; "paraphrase" cases deliberately use different words, which is where dense retrieval
and fusion should help. Tests pin the result so a retrieval change cannot silently regress.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp_server.rag import HybridRetriever, build_embedder, load_corpus

ROOT = Path(__file__).resolve().parent.parent
MODES = ("bm25", "dense", "hybrid")


@dataclass
class Scores:
    mode: str
    kind: str
    cases: int
    recall_at_1: float
    recall_at_3: float
    mrr: float


def load_cases(path: Path = ROOT / "eval" / "retrieval_qa.jsonl") -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def evaluate(retriever: HybridRetriever, cases: list[dict], mode: str, kind: str = "all") -> Scores:
    selected = [c for c in cases if kind == "all" or c["kind"] == kind]
    r1 = r3 = rr = 0.0
    for case in selected:
        ids = [h.chunk.chunk_id for h in retriever.search(case["query"], top_k=10, mode=mode)]  # type: ignore[arg-type]
        ranks = [ids.index(e) + 1 for e in case["expected"] if e in ids]
        best = min(ranks) if ranks else None
        r1 += best == 1
        r3 += best is not None and best <= 3
        rr += 1 / best if best else 0
    n = len(selected) or 1
    return Scores(mode, kind, len(selected), round(r1 / n, 3), round(r3 / n, 3), round(rr / n, 3))


def run(corpus_dir: Path = ROOT / "corpus", embedder: str = "hashing", model_path: str | None = None) -> list[Scores]:
    retriever = HybridRetriever(load_corpus(corpus_dir), build_embedder(embedder, model_path))
    cases = load_cases()
    return [evaluate(retriever, cases, mode, kind) for kind in ("all", "lexical", "paraphrase", "morphology") for mode in MODES]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--embedder", default="hashing", choices=["hashing", "sentence-transformers"])
    parser.add_argument("--model-path")
    args = parser.parse_args()
    results = run(embedder=args.embedder, model_path=args.model_path)
    if args.json:
        print(json.dumps([asdict(s) for s in results], indent=1))
        return
    print(f"{'subset':<11}{'mode':<8}{'n':>4}{'R@1':>8}{'R@3':>8}{'MRR':>8}")
    for s in results:
        print(f"{s.kind:<11}{s.mode:<8}{s.cases:>4}{s.recall_at_1:>8.3f}{s.recall_at_3:>8.3f}{s.mrr:>8.3f}")


if __name__ == "__main__":
    main()
