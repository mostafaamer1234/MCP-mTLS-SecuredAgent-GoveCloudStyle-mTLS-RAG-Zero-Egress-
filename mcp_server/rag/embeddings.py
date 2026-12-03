"""Embedders. Everything runs in-process: zero egress means no embedding API.

* `HashingEmbedder` (default, deterministic): signed feature hashing of words and
  character 3- and 4-grams into a fixed-size vector, L2-normalised. Character
  n-grams give it morphology that BM25 lacks ("encrypt" ~ "encryption" ~ "encrypted"),
  it needs no model files, and identical input always gives identical output, so
  retrieval tests are stable.
* `SentenceTransformerEmbedder` (optional): a real local model loaded from a directory
  baked into the image (`EMBEDDING_MODEL_PATH`). It never downloads: if the package or
  the files are missing, `build_embedder` falls back to hashing and says so.
"""

from __future__ import annotations

import hashlib
import logging
import os
from typing import Protocol

import numpy as np

from .documents import tokenize

log = logging.getLogger(__name__)


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> np.ndarray: ...


class HashingEmbedder:
    def __init__(self, dim: int = 1024, char_ngrams: tuple[int, ...] = (3, 4)):
        self.dim = dim
        self.char_ngrams = char_ngrams
        self.name = f"hashing-{dim}"

    def _features(self, text: str) -> dict[str, float]:
        feats: dict[str, float] = {}
        for w in tokenize(text):
            feats[f"w:{w}"] = feats.get(f"w:{w}", 0.0) + 1.0
            padded = f"<{w}>"
            grams = [padded[i : i + n] for n in self.char_ngrams for i in range(max(1, len(padded) - n + 1))]
            weight = 1.0 / len(grams) ** 0.5  # a word's n-grams together weigh about as much as the word
            for g in grams:
                feats[f"c:{g}"] = feats.get(f"c:{g}", 0.0) + weight
        return feats

    def _vector(self, text: str) -> np.ndarray:
        vec = np.zeros(self.dim, dtype=np.float32)
        for feat, weight in self._features(text).items():
            h = int.from_bytes(hashlib.blake2b(feat.encode(), digest_size=8).digest(), "little")
            vec[h % self.dim] += weight if (h >> 63) & 1 else -weight  # sign bit reduces collision bias
        norm = float(np.linalg.norm(vec))
        return vec / norm if norm else vec

    def embed(self, texts: list[str]) -> np.ndarray:
        return np.vstack([self._vector(t) for t in texts]) if texts else np.zeros((0, self.dim), dtype=np.float32)


class SentenceTransformerEmbedder:
    def __init__(self, model_path: str):
        os.environ.setdefault("HF_HUB_OFFLINE", "1")  # belt and braces: never reach the Hub
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
        from sentence_transformers import SentenceTransformer  # optional dependency

        self._model = SentenceTransformer(model_path, device="cpu")
        dimension = getattr(self._model, "get_embedding_dimension", None) or self._model.get_sentence_embedding_dimension
        self.dim = int(dimension() or 0)
        self.name = f"st:{os.path.basename(model_path.rstrip('/'))}"

    def embed(self, texts: list[str]) -> np.ndarray:
        return np.asarray(self._model.encode(texts, normalize_embeddings=True, show_progress_bar=False), dtype=np.float32)


def build_embedder(kind: str = "hashing", model_path: str | None = None) -> Embedder:
    if kind == "sentence-transformers":
        if not model_path or not os.path.isdir(model_path):
            log.warning("embedding model directory %r not found; using the hashing embedder", model_path)
        else:
            try:
                return SentenceTransformerEmbedder(model_path)
            except Exception as exc:  # ImportError, corrupt files, ...
                log.warning("could not load local embedding model (%s); using the hashing embedder", exc)
    elif kind != "hashing":
        raise ValueError(f"unknown embedder {kind!r}")
    return HashingEmbedder()
