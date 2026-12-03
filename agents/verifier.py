"""Domain verification of tool results: the agent does not trust the server's self-report.

Schema validation (in the executor) proves a result has the right *shape*. This module
checks that it is *useful and grounded*: a search returned passages; an answer cites at
least one source, cites only sources that were retrieved, and every sentence carries a
citation; the audit chain is intact.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_CITE = re.compile(r"\[(\d+)\]")
_SENTENCE = re.compile(r"(?<=[.!?\]])\s+(?=[A-Z0-9\"'(])")


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str


def verify(tool: str, result: dict[str, Any] | None) -> Verdict:
    if not isinstance(result, dict):
        return Verdict(False, "missing structured result")
    if tool == "search_docs":
        hits = result.get("hits") or []
        return Verdict(bool(hits), f"{len(hits)} passages retrieved" if hits else "no documents matched")
    if tool == "rag_answer":
        answer = result.get("answer", "")
        retrieved = {c["id"] for c in result.get("citations", [])}
        cited = {int(n) for n in _CITE.findall(answer)}
        if not cited:
            return Verdict(False, "answer contains no citations")
        if cited - retrieved:
            return Verdict(False, f"answer cites sources that were not retrieved: {sorted(cited - retrieved)}")
        uncited = [s for s in _SENTENCE.split(answer) if s.strip() and not _CITE.search(s)]
        if uncited:
            return Verdict(False, f"{len(uncited)} sentence(s) without a citation")
        chunk_ids = [c["chunk_id"] for c in result.get("citations", []) if c["id"] in cited]
        return Verdict(True, f"grounded in {', '.join(chunk_ids)}")
    if tool == "audit_status":
        ok = bool(result.get("chain_ok"))
        return Verdict(ok, f"audit chain intact ({result.get('records')} records)" if ok else f"audit chain broken: {result.get('reason')}")
    return Verdict(False, f"no verifier for tool {tool!r}")  # deny by default on the client too
