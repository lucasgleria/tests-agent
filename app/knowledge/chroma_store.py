from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from app.knowledge.loader import load_chunked_documents

DEFAULT_CHROMA_PATH = Path("data/cache/chroma")
DEFAULT_CHROMA_COLLECTION = "cybersec_knowledge"
EMBEDDING_DIMENSIONS = 64


class LocalHashEmbeddingFunction:
    """Small deterministic embedding function for offline ChromaDB demos."""

    def __call__(self, input: list[str]) -> list[list[float]]:  # noqa: A002 - Chroma expects this parameter name.
        return [_hash_embedding(text) for text in input]


def build_chroma_collection(
    knowledge_dir: Path | str = "knowledge_docs",
    persist_path: Path | str = DEFAULT_CHROMA_PATH,
    collection_name: str = DEFAULT_CHROMA_COLLECTION,
) -> Any:
    chromadb = _chromadb()
    client = chromadb.PersistentClient(path=str(persist_path))
    collection = client.get_or_create_collection(
        name=collection_name,
        embedding_function=LocalHashEmbeddingFunction(),
    )

    documents = load_chunked_documents(knowledge_dir)
    ids = [_document_id(index, document.source, document.title) for index, document in enumerate(documents)]
    if ids:
        existing = collection.get(ids=ids)
        existing_ids = set(existing.get("ids") or [])
        new_items = [
            (item_id, document)
            for item_id, document in zip(ids, documents, strict=True)
            if item_id not in existing_ids
        ]
        if new_items:
            collection.add(
                ids=[item_id for item_id, _ in new_items],
                documents=[document.body for _, document in new_items],
                metadatas=[
                    {
                        "source": document.source,
                        "title": document.title,
                    }
                    for _, document in new_items
                ],
            )
    return collection


def search_chroma_collection(
    query: str,
    knowledge_dir: Path | str = "knowledge_docs",
    persist_path: Path | str = DEFAULT_CHROMA_PATH,
    collection_name: str = DEFAULT_CHROMA_COLLECTION,
    limit: int = 3,
) -> list[dict[str, Any]]:
    if not query.strip():
        return []
    collection = build_chroma_collection(
        knowledge_dir=knowledge_dir,
        persist_path=persist_path,
        collection_name=collection_name,
    )
    result = collection.query(query_texts=[query], n_results=limit)
    documents = (result.get("documents") or [[]])[0]
    metadatas = (result.get("metadatas") or [[]])[0]
    distances = (result.get("distances") or [[]])[0]
    matches: list[dict[str, Any]] = []
    for index, document in enumerate(documents):
        metadata = metadatas[index] if index < len(metadatas) and isinstance(metadatas[index], dict) else {}
        distance = distances[index] if index < len(distances) else None
        matches.append(
            {
                "source": str(metadata.get("source") or "chroma"),
                "title": str(metadata.get("title") or "Knowledge document"),
                "body": str(document or ""),
                "distance": float(distance) if distance is not None else 0.0,
            }
        )
    return matches


def _chromadb() -> Any:
    try:
        import chromadb
    except ImportError as exc:
        raise RuntimeError(
            "ChromaDB knowledge backend requires installing the optional vector dependencies: "
            "pip install -e .[vector]"
        ) from exc
    return chromadb


def _document_id(index: int, source: str, title: str) -> str:
    digest = hashlib.sha256(f"{index}:{source}:{title}".encode()).hexdigest()
    return digest[:32]


def _hash_embedding(text: str) -> list[float]:
    vector = [0.0] * EMBEDDING_DIMENSIONS
    for token in text.lower().split():
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        bucket = digest[0] % EMBEDDING_DIMENSIONS
        vector[bucket] += 1.0
    length = sum(value * value for value in vector) ** 0.5
    if not length:
        return vector
    return [value / length for value in vector]
