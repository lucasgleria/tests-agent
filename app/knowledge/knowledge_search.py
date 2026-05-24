from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_KNOWLEDGE_DIR = Path("knowledge_docs")
STOP_WORDS = {
    "a",
    "an",
    "and",
    "as",
    "de",
    "da",
    "do",
    "em",
    "for",
    "in",
    "is",
    "o",
    "of",
    "on",
    "or",
    "the",
    "to",
    "with",
}


@dataclass(frozen=True, slots=True)
class KnowledgeMatch:
    source: str
    title: str
    snippet: str
    score: int

    def reference(self) -> str:
        return f"{self.source} - {self.title}"


def search_knowledge(query: str, knowledge_dir: Path | str = DEFAULT_KNOWLEDGE_DIR, limit: int = 3) -> list[KnowledgeMatch]:
    terms = _terms(query)
    if not terms:
        return []

    matches: list[KnowledgeMatch] = []
    for path in sorted(Path(knowledge_dir).glob("*.md")):
        for title, body in _sections(path):
            body_terms = set(_terms(f"{title} {body}"))
            score = len(terms & body_terms)
            if score:
                matches.append(
                    KnowledgeMatch(
                        source=str(path),
                        title=title,
                        snippet=_snippet(body),
                        score=score,
                    )
                )

    return sorted(matches, key=lambda match: (-match.score, match.source, match.title))[:limit]


def _sections(path: Path) -> list[tuple[str, str]]:
    text = path.read_text(encoding="utf-8")
    sections: list[tuple[str, str]] = []
    current_title = path.stem
    current_lines: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            if current_lines:
                sections.append((current_title, "\n".join(current_lines).strip()))
            current_title = stripped.lstrip("#").strip() or path.stem
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines:
        sections.append((current_title, "\n".join(current_lines).strip()))
    return sections


def _terms(text: str) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-zA-Z0-9_-]{3,}", text.lower())
        if token not in STOP_WORDS
    }


def _snippet(text: str, max_length: int = 240) -> str:
    compact = " ".join(text.split())
    if len(compact) <= max_length:
        return compact
    return compact[: max_length - 3].rstrip() + "..."
