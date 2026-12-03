"""Document ingestion and chunking.

Markdown is split at headings first (a heading section is a natural, citable unit), then
long sections are packed into windows of whole sentences with a one-sentence overlap so a
fact that spans a window boundary is still retrievable. Chunk ids are stable and readable
(`zero-egress/what-zero-egress-means#1`), and each chunk carries a content checksum so a
citation can be tied to the exact text that was indexed.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_SUFFIXES = (".md", ".markdown", ".txt")
_TOKEN = re.compile(r"[a-z0-9]+")
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")
_STOP = frozenset(
    "a an and are as at be by can do does for from has have how in is it its of on or should that the this to what when where which why "
    "with would you your".split()
)


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


def split_sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENTENCE.split(text) if s.strip()]


def slugify(text: str) -> str:
    return "-".join(_TOKEN.findall(text.lower()))[:60] or "section"


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    source: str
    section: str
    text: str
    checksum: str


@dataclass(frozen=True)
class Section:
    source: str
    title: str
    text: str


def parse_markdown(path: Path) -> list[Section]:
    sections: list[Section] = []
    title, buf = path.stem, []

    def flush() -> None:
        body = " ".join(" ".join(buf).split())
        if body:
            sections.append(Section(path.name, title, body))

    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            flush()
            buf = []
            title = line.lstrip("#").strip() or title
        else:
            buf.append(line)
    flush()
    return sections


def chunk_section(section: Section, *, max_words: int = 90, overlap_sentences: int = 1) -> list[tuple[str, str]]:
    """Pack whole sentences into windows of at most `max_words` (a single long sentence stays whole)."""
    sentences = split_sentences(section.text)
    windows: list[list[str]] = []
    current: list[str] = []
    words = 0
    for sent in sentences:
        n = len(sent.split())
        if current and words + n > max_words:
            windows.append(current)
            current = current[-overlap_sentences:] if overlap_sentences else []
            words = sum(len(s.split()) for s in current)
        current.append(sent)
        words += n
    if current:
        windows.append(current)
    return [(section.title, " ".join(w)) for w in windows]


def load_corpus(corpus_dir: str | Path, *, max_words: int = 90) -> list[Chunk]:
    root = Path(corpus_dir)
    chunks: list[Chunk] = []
    for path in sorted(p for p in root.rglob("*") if p.suffix.lower() in SUPPORTED_SUFFIXES and p.is_file()):
        sections = (
            parse_markdown(path) if path.suffix.lower() != ".txt" else [Section(path.name, path.stem, " ".join(path.read_text(encoding="utf-8").split()))]
        )
        seen: dict[str, int] = {}
        for section in sections:
            for title, text in chunk_section(section, max_words=max_words):
                base = f"{path.stem}/{slugify(title)}"
                seen[base] = seen.get(base, 0) + 1
                checksum = hashlib.sha256(text.encode()).hexdigest()[:16]
                chunks.append(Chunk(f"{base}#{seen[base]}", path.name, title, text, checksum))
    if not chunks:
        raise ValueError(f"no documents found in {root} (supported: {', '.join(SUPPORTED_SUFFIXES)})")
    return chunks
