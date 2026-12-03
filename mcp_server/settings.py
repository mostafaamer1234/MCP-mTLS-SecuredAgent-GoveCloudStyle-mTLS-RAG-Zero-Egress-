"""Server configuration, read once from the environment (12-factor). See .env.example."""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

ROOT = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(x.strip() for x in os.getenv(name, default).split(",") if x.strip())


@dataclass(frozen=True)
class Settings:
    policy_file: Path = ROOT / "config" / "policy.yaml"
    corpus_dir: Path = ROOT / "corpus"
    audit_log: Path = ROOT / "logs" / "audit.jsonl"
    audit_hmac_key: str | None = None
    audit_fsync: bool = True
    audit_stdout: bool = False  # mirror audit records to stdout (CloudWatch Logs via awslogs)
    zero_egress: bool = True
    egress_allowlist: tuple[str, ...] = ()
    egress_block_subprocess: bool = True
    identity_source: Literal["tls", "gateway"] = "tls"
    gateway_subject_header: str = "x-client-cert-subject"
    gateway_fingerprint_header: str | None = "x-client-cert-fingerprint"
    trusted_proxy_cidrs: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ("localhost:*", "127.0.0.1:*", "mcp-server:*")
    embedder: Literal["hashing", "sentence-transformers"] = "hashing"
    embedding_model_path: str | None = None
    chunk_max_words: int = 90
    ollama_url: str | None = None
    ollama_model: str = "llama3.2"
    llm_timeout_s: float = 60.0
    max_request_bytes: int = 1_000_000
    log_level: str = "INFO"
    log_json: bool = True

    @classmethod
    def from_env(cls, **overrides: Any) -> Settings:
        base = cls(
            policy_file=Path(os.getenv("POLICY_FILE", str(cls.policy_file))),
            corpus_dir=Path(os.getenv("CORPUS_DIR", str(cls.corpus_dir))),
            audit_log=Path(os.getenv("AUDIT_LOG", str(cls.audit_log))),
            audit_hmac_key=os.getenv("AUDIT_HMAC_KEY") or None,
            audit_fsync=_bool("AUDIT_FSYNC", True),
            audit_stdout=_bool("AUDIT_STDOUT", False),
            zero_egress=_bool("ZERO_EGRESS", True),
            egress_allowlist=_list("EGRESS_ALLOWLIST"),
            egress_block_subprocess=_bool("EGRESS_BLOCK_SUBPROCESS", True),
            identity_source=os.getenv("IDENTITY_SOURCE", "tls"),  # type: ignore[arg-type]
            gateway_subject_header=os.getenv("GATEWAY_SUBJECT_HEADER", "x-client-cert-subject"),
            gateway_fingerprint_header=os.getenv("GATEWAY_FINGERPRINT_HEADER", "x-client-cert-fingerprint") or None,
            trusted_proxy_cidrs=_list("TRUSTED_PROXY_CIDRS"),
            allowed_hosts=_list("ALLOWED_HOSTS", "localhost:*,127.0.0.1:*,mcp-server:*"),
            embedder=os.getenv("EMBEDDER", "hashing"),  # type: ignore[arg-type]
            embedding_model_path=os.getenv("EMBEDDING_MODEL_PATH") or None,
            chunk_max_words=int(os.getenv("CHUNK_MAX_WORDS", "90")),
            ollama_url=os.getenv("OLLAMA_URL") or None,
            ollama_model=os.getenv("OLLAMA_MODEL", "llama3.2"),
            llm_timeout_s=float(os.getenv("LLM_TIMEOUT_S", "60")),
            max_request_bytes=int(os.getenv("MAX_REQUEST_BYTES", "1000000")),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            log_json=_bool("LOG_JSON", True),
        )
        return replace(base, **overrides)
