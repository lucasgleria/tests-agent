from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEFAULT_KNOWLEDGE_DIR = Path("knowledge_docs")


@dataclass(frozen=True, slots=True)
class KnowledgeDocument:
    source: str
    title: str
    body: str


def load_markdown_documents(knowledge_dir: Path | str = DEFAULT_KNOWLEDGE_DIR) -> list[KnowledgeDocument]:
    documents: list[KnowledgeDocument] = []
    for path in sorted(Path(knowledge_dir).glob("*.md")):
        documents.extend(_documents_from_markdown(path))
    return documents


def chunk_document(document: KnowledgeDocument, max_words: int = 120) -> list[KnowledgeDocument]:
    words = document.body.split()
    if len(words) <= max_words:
        return [document]

    chunks: list[KnowledgeDocument] = []
    for index in range(0, len(words), max_words):
        body = " ".join(words[index : index + max_words])
        chunks.append(
            KnowledgeDocument(
                source=document.source,
                title=f"{document.title} chunk {len(chunks) + 1}",
                body=body,
            )
        )
    return chunks


def load_chunked_documents(
    knowledge_dir: Path | str = DEFAULT_KNOWLEDGE_DIR,
    max_words: int = 120,
) -> list[KnowledgeDocument]:
    chunks: list[KnowledgeDocument] = []
    for document in load_markdown_documents(knowledge_dir):
        chunks.extend(chunk_document(document, max_words=max_words))
    return chunks


def _documents_from_markdown(path: Path) -> list[KnowledgeDocument]:
    text = path.read_text(encoding="utf-8")
    documents: list[KnowledgeDocument] = []
    current_title = path.stem
    current_lines: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            if current_lines:
                documents.append(
                    KnowledgeDocument(
                        source=str(path),
                        title=current_title,
                        body="\n".join(current_lines).strip(),
                    )
                )
            current_title = stripped.lstrip("#").strip() or path.stem
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines:
        documents.append(
            KnowledgeDocument(
                source=str(path),
                title=current_title,
                body="\n".join(current_lines).strip(),
            )
        )
    return [document for document in documents if document.body]
