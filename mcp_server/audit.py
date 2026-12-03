"""Append-only, hash-chained JSONL audit log.

Every security decision (tool allow / deny / error, egress block) becomes one JSON line:

    {"seq": 7, "ts": "...", "event": "tool_call", "tool": "rag_answer", "principal": "research-agent",
     "cert_fingerprint": "...", "decision": "allow", "args_digest": "...", "latency_ms": 3.1,
     "trace_id": "...", "detail": null, "prev_hash": "<hash of record 6>", "hash": "<sha256 of this record>"}

Properties:

* Tamper-evident: `hash` covers the canonical JSON of the record including `prev_hash`, and
  `seq` must be contiguous. Editing, deleting, inserting or reordering any record breaks the
  chain at that point, and `verify_chain` reports the first bad line.
* Truncation-evident with an anchor: deleting the *last* records leaves a valid shorter chain.
  `head()` returns `{seq, hash}`; store it somewhere the writer cannot modify (CloudWatch,
  S3 Object Lock) and pass it to `verify_chain(anchor=...)` to detect truncation or a rewrite.
* Multi-writer safe: each append takes an exclusive `flock` and reads the current tail from
  the file itself, so several processes appending to the same file keep one chain.
* No second copy of sensitive data: arguments are stored as an HMAC-SHA256 digest when
  `AUDIT_HMAC_KEY` is set (SHA-256 otherwise), so the log can prove *what* was asked without
  containing it, and short guessable arguments cannot be dictionary-tested without the key.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import hmac
import json
import logging
import os
import threading
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
_TAIL_BLOCK = 8192


def canonical(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(body).encode()).hexdigest()


@dataclass(frozen=True)
class Anchor:
    seq: int
    hash: str


@dataclass
class ChainReport:
    ok: bool
    records: int
    broken_at: int | None = None  # 1-based line number of the first bad record
    reason: str | None = None
    head: Anchor | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLog:
    def __init__(
        self,
        path: str | Path,
        *,
        hmac_key: bytes | None = None,
        fsync: bool = True,
        mirror: logging.Logger | None = None,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._hmac_key = hmac_key
        self._fsync = fsync
        self._mirror = mirror  # e.g. a stdout logger shipped to CloudWatch Logs
        self._lock = threading.Lock()

    @property
    def digest_alg(self) -> str:
        return "hmac-sha256" if self._hmac_key else "sha256"

    def digest_args(self, args: Any) -> str:
        data = canonical(args if isinstance(args, dict) else {"_": args}).encode()
        if self._hmac_key:
            return hmac.new(self._hmac_key, data, hashlib.sha256).hexdigest()
        return hashlib.sha256(data).hexdigest()

    def record(
        self,
        *,
        event: str,
        decision: str,
        tool: str | None = None,
        principal: str | None = None,
        cert_fingerprint: str | None = None,
        args: Any = None,
        latency_ms: float | None = None,
        detail: str | None = None,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "ts": dt.datetime.now(dt.UTC).isoformat(timespec="microseconds"),
            "event": event,
            "decision": decision,
            "tool": tool,
            "principal": principal,
            "cert_fingerprint": cert_fingerprint,
            "args_digest": None if args is None else self.digest_args(args),
            "args_digest_alg": None if args is None else self.digest_alg,
            "latency_ms": None if latency_ms is None else round(latency_ms, 3),
            "detail": detail,
            "trace_id": trace_id,
        }
        with self._lock, self.path.open("a+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                last = _read_last_record(f)
                body["seq"] = (last["seq"] + 1) if last else 1
                body["prev_hash"] = last["hash"] if last else GENESIS
                body["hash"] = record_hash(body)
                f.seek(0, os.SEEK_END)
                f.write((canonical(body) + "\n").encode())
                f.flush()
                if self._fsync:
                    os.fsync(f.fileno())
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        if self._mirror is not None:
            self._mirror.info("audit", extra={"audit": body})
        return body

    def head(self) -> Anchor | None:
        with self.path.open("rb") as f:
            last = _read_last_record(f)
        return Anchor(last["seq"], last["hash"]) if last else None

    def tail(self, n: int = 20) -> list[dict[str, Any]]:
        if n <= 0:
            return []
        lines: list[str] = []
        with self.path.open("rb") as f:
            for line in _reverse_lines(f):
                lines.append(line)
                if len(lines) == n:
                    break
        return [json.loads(ln) for ln in reversed(lines)]


def _reverse_lines(f: Any) -> Iterator[str]:
    """Yield non-empty lines from the end of a binary file without reading it all."""
    f.seek(0, os.SEEK_END)
    pos, buf = f.tell(), b""
    while pos > 0:
        step = min(_TAIL_BLOCK, pos)
        pos -= step
        f.seek(pos)
        buf = f.read(step) + buf
        parts = buf.split(b"\n")
        buf = parts[0]
        for part in reversed(parts[1:]):
            if part.strip():
                yield part.decode()
    if buf.strip():
        yield buf.decode()


def _read_last_record(f: Any) -> dict[str, Any] | None:
    for line in _reverse_lines(f):
        return json.loads(line)
    return None


def verify_chain(path: str | Path, anchor: Anchor | None = None) -> ChainReport:
    """Walk the whole file from genesis; report the first record that breaks the chain."""
    path = Path(path)
    if not path.exists():
        return ChainReport(ok=anchor is None, records=0, reason=None if anchor is None else "log missing but an anchor exists")
    prev_hash, expected_seq, count = GENESIS, 1, 0
    anchor_seen = anchor is None
    with path.open() as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            count += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return ChainReport(False, count, lineno, "line is not valid JSON")
            claimed = rec.pop("hash", None)
            if rec.get("seq") != expected_seq:
                return ChainReport(False, count, lineno, f"expected seq {expected_seq}, found {rec.get('seq')}")
            if rec.get("prev_hash") != prev_hash:
                return ChainReport(False, count, lineno, "prev_hash does not match the previous record")
            if record_hash(rec) != claimed:
                return ChainReport(False, count, lineno, "record contents were modified")
            if anchor is not None and rec["seq"] == anchor.seq:
                if claimed != anchor.hash:
                    return ChainReport(False, count, lineno, "record does not match the external anchor (history rewritten)")
                anchor_seen = True
            prev_hash, expected_seq = claimed, expected_seq + 1
    head = Anchor(expected_seq - 1, prev_hash) if count else None
    if not anchor_seen:
        return ChainReport(False, count, None, f"log ends before anchored record seq {anchor.seq} (truncated)", head)  # type: ignore[union-attr]
    return ChainReport(True, count, head=head)
