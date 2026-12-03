"""Grounded answers with citations, plus a grounding check that does not trust the generator.

Default generator is extractive: the best-matching sentences are copied verbatim from the
retrieved chunks and tagged `[n]`, so every claim is supported by construction. If an LLM
provider is configured (a local Ollama inside the boundary), it writes the answer from the
numbered sources instead; if it is unavailable for any reason, including the egress guard
blocking it, the extractive path answers and the response says so.

`check_grounding` re-derives, from the answer text alone, which sources are cited, whether
any citation points outside the retrieved set, which sentences carry no citation, and which
cited sentences share too few content words with the sources they cite (a cheap
faithfulness proxy; an LLM judge validated against labels is the next step).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from llm_providers import LLMProvider, LLMUnavailable

from .documents import split_sentences, tokenize
from .retriever import Hit

_CITE = re.compile(r"\[(\d+)\]")
# Answer sentences end at . ! ? or at a citation group: "Claim one. [1] Claim two [2]."
_ANSWER_SENTENCE = re.compile(r"(?<=[.!?\]])\s+(?=[A-Z0-9\"'(])")
SUPPORT_THRESHOLD = 0.3

SYSTEM_PROMPT = (
    "You answer questions for a compliance team using ONLY the numbered sources provided. "
    "Cite every sentence with its source number in square brackets, like [1]. "
    "If the sources do not contain the answer, say that you cannot answer from the sources."
)


@dataclass
class Grounding:
    cited: list[int] = field(default_factory=list)
    unknown_citations: list[int] = field(default_factory=list)
    uncited_sentences: int = 0
    weakly_supported: list[int] = field(default_factory=list)  # 1-based sentence numbers

    @property
    def grounded(self) -> bool:
        return bool(self.cited) and not self.unknown_citations and not self.uncited_sentences and not self.weakly_supported


def cited_ids(text: str) -> set[int]:
    return {int(n) for n in _CITE.findall(text)}


def extractive_answer(query: str, hits: list[Hit], max_sentences: int = 3) -> str:
    """Pick the sentences that share the most query terms, then present them in source order."""
    terms = set(tokenize(query))
    scored: list[tuple[float, int, int, str]] = []
    for idx, hit in enumerate(hits, start=1):
        for pos, sent in enumerate(split_sentences(hit.chunk.text)):
            overlap = len(terms & set(tokenize(sent)))
            if overlap:
                scored.append((overlap + hit.score / 10, idx, pos, sent))
    # more shared terms first; ties go to the better-ranked source, then the earlier sentence
    scored.sort(key=lambda t: (-t[0], t[1], t[2]))
    picked: list[tuple[int, int, str]] = []
    seen: set[str] = set()
    for _, idx, pos, sent in scored:
        if sent not in seen:
            seen.add(sent)
            picked.append((idx, pos, sent))
        if len(picked) == max_sentences:
            break
    return " ".join(f"{sent} [{idx}]" for idx, _, sent in sorted(picked))


def build_prompt(query: str, hits: list[Hit]) -> str:
    sources = "\n".join(f"[{i}] ({h.chunk.source} / {h.chunk.section}) {h.chunk.text}" for i, h in enumerate(hits, 1))
    return f"Sources:\n{sources}\n\nQuestion: {query}\nAnswer:"


def check_grounding(answer: str, hits: list[Hit]) -> Grounding:
    g = Grounding()
    valid = set(range(1, len(hits) + 1))
    g.cited = sorted(cited_ids(answer))
    g.unknown_citations = sorted(set(g.cited) - valid)
    for n, sentence in enumerate((s for s in _ANSWER_SENTENCE.split(answer) if s.strip()), start=1):
        refs = cited_ids(sentence) & valid
        claim = set(tokenize(_CITE.sub("", sentence)))
        if not cited_ids(sentence):
            g.uncited_sentences += 1
            continue
        if not refs or not claim:
            continue
        support = set().union(*(set(tokenize(hits[r - 1].chunk.text)) for r in refs))
        if len(claim & support) / len(claim) < SUPPORT_THRESHOLD:
            g.weakly_supported.append(n)
    return g


NO_ANSWER = "The retrieved sources do not answer this question."


def _extractive_or_none(query: str, hits: list[Hit], label: str) -> tuple[str, str]:
    text = extractive_answer(query, hits)
    return (text, label) if text else (NO_ANSWER, "none")


async def generate_answer(query: str, hits: list[Hit], llm: LLMProvider | None = None) -> tuple[str, str]:
    """Return (answer_text, generator).

    An LLM answer is only returned if it passes `check_grounding`; otherwise the extractive
    answer is returned and the generator label says why. The model can make an answer more
    fluent, never less supported.
    """
    if not hits:
        return "No supporting documents were found for this question.", "none"
    if llm is None:
        return _extractive_or_none(query, hits, "extractive")
    try:
        text = (await llm.generate(build_prompt(query, hits), system=SYSTEM_PROMPT)).strip()
    except LLMUnavailable:
        return _extractive_or_none(query, hits, "extractive (llm unavailable)")
    if not check_grounding(text, hits).grounded:
        return _extractive_or_none(query, hits, "extractive (llm answer failed grounding)")
    return text, llm.name
