"""Provision a local embedding model directory, ahead of time and outside the boundary.

This is the only step in the project that downloads anything, and it runs at build time
(or on an admin workstation), never in the server: the server loads the directory with
the Hub disabled (HF_HUB_OFFLINE=1) and falls back to the hashing embedder if it is missing.

    pip install ".[embeddings]"
    python scripts/fetch_embedding_model.py --out models/all-MiniLM-L6-v2
    EMBEDDER=sentence-transformers EMBEDDING_MODEL_PATH=models/all-MiniLM-L6-v2 python run_server.py
"""

from __future__ import annotations

import argparse

DEFAULT_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--out", default="models/all-MiniLM-L6-v2")
    args = parser.parse_args()
    from sentence_transformers import SentenceTransformer  # optional dependency

    SentenceTransformer(args.model, device="cpu").save(args.out)
    print(f"saved {args.model} to {args.out}")


if __name__ == "__main__":
    main()
