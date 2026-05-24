from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from app.knowledge.chroma_store import DEFAULT_CHROMA_PATH, search_chroma_collection
from app.knowledge.knowledge_search import DEFAULT_KNOWLEDGE_DIR, KnowledgeMatch, search_knowledge
from app.knowledge.vector_store import DEFAULT_INDEX_PATH, build_index, load_index, search_index

KnowledgeBackend = Literal["simple", "vector", "chroma"]
VALID_KNOWLEDGE_BACKENDS = {"simple", "vector", "chroma"}


def configured_knowledge_backend(value: str | None = None) -> KnowledgeBackend:
    raw_value = value if value is not None else os.getenv("CYBER_KNOWLEDGE_BACKEND", "simple")
    backend = raw_value.strip().lower()
    if backend not in VALID_KNOWLEDGE_BACKENDS:
        allowed = ", ".join(sorted(VALID_KNOWLEDGE_BACKENDS))
        raise ValueError(f"Knowledge backend must be one of: {allowed}.")
    return backend  # type: ignore[return-value]


def search_configured_knowledge(
    query: str,
    backend: str | None = None,
    knowledge_dir: Path | str = DEFAULT_KNOWLEDGE_DIR,
    index_path: Path | str = DEFAULT_INDEX_PATH,
    chroma_path: Path | str = DEFAULT_CHROMA_PATH,
    limit: int = 3,
) -> list[KnowledgeMatch]:
    selected = configured_knowledge_backend(backend)
    if selected == "simple":
        return search_knowledge(query=query, knowledge_dir=knowledge_dir, limit=limit)
    if selected == "chroma":
        matches = search_chroma_collection(
            query=query,
            knowledge_dir=knowledge_dir,
            persist_path=chroma_path,
            limit=limit,
        )
        return [
            KnowledgeMatch(
                source=match["source"],
                title=match["title"],
                snippet=_snippet(match["body"]),
                score=len(matches) - index_position,
            )
            for index_position, match in enumerate(matches)
        ]

    index = load_index(index_path)
    if not index:
        index = build_index(knowledge_dir)
    matches = search_index(query, index, limit=limit)
    return [
        KnowledgeMatch(
            source=match.source,
            title=match.title,
            snippet=_snippet(match.body),
            score=len(matches) - index_position,
        )
        for index_position, match in enumerate(matches)
    ]


def _snippet(text: str, max_length: int = 240) -> str:
    compact = " ".join(text.split())
    if len(compact) <= max_length:
        return compact
    return compact[: max_length - 3].rstrip() + "..."
