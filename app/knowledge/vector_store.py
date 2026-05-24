from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from app.knowledge.loader import load_chunked_documents

DEFAULT_INDEX_PATH = Path("data/cache/knowledge_index.json")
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
class IndexedDocument:
    source: str
    title: str
    body: str
    vector: dict[str, int]


def build_index(knowledge_dir: Path | str = "knowledge_docs") -> list[IndexedDocument]:
    return [
        IndexedDocument(
            source=document.source,
            title=document.title,
            body=document.body,
            vector=dict(Counter(_terms(f"{document.title} {document.body}"))),
        )
        for document in load_chunked_documents(knowledge_dir)
    ]


def save_index(index: list[IndexedDocument], path: Path | str = DEFAULT_INDEX_PATH) -> Path:
    index_path = Path(path)
    index_path.parent.mkdir(parents=True, exist_ok=True)
    payload = [
        {
            "source": item.source,
            "title": item.title,
            "body": item.body,
            "vector": item.vector,
        }
        for item in index
    ]
    index_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return index_path


def load_index(path: Path | str = DEFAULT_INDEX_PATH) -> list[IndexedDocument]:
    index_path = Path(path)
    if not index_path.exists():
        return []
    data = json.loads(index_path.read_text(encoding="utf-8"))
    return [
        IndexedDocument(
            source=str(item["source"]),
            title=str(item["title"]),
            body=str(item["body"]),
            vector={str(key): int(value) for key, value in item.get("vector", {}).items()},
        )
        for item in data
    ]


def refresh_index(
    knowledge_dir: Path | str = "knowledge_docs",
    path: Path | str = DEFAULT_INDEX_PATH,
) -> Path:
    return save_index(build_index(knowledge_dir), path)


def search_index(query: str, index: list[IndexedDocument], limit: int = 3) -> list[IndexedDocument]:
    query_terms = Counter(_terms(query))
    if not query_terms:
        return []

    scored = []
    for item in index:
        score = sum(min(weight, item.vector.get(term, 0)) for term, weight in query_terms.items())
        if score:
            scored.append((score, item))
    return [item for _, item in sorted(scored, key=lambda pair: (-pair[0], pair[1].source, pair[1].title))[:limit]]


def _terms(text: str) -> list[str]:
    return [
        token
        for token in re.findall(r"[a-zA-Z0-9_-]{3,}", text.lower())
        if token not in STOP_WORDS
    ]
