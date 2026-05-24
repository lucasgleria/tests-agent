from app.knowledge.backends import configured_knowledge_backend, search_configured_knowledge
from app.knowledge.chroma_store import LocalHashEmbeddingFunction
from app.knowledge.knowledge_search import search_knowledge
from app.knowledge.loader import load_chunked_documents
from app.knowledge.vector_store import build_index, search_index


def test_search_knowledge_finds_defensive_triage_guidance() -> None:
    matches = search_knowledge("internet-facing CVE severity evidence confidence")

    assert matches
    assert matches[0].score > 0
    assert any("defensive-triage.md" in match.source for match in matches)


def test_search_knowledge_returns_empty_for_unrelated_query() -> None:
    matches = search_knowledge("banana smoothie recipe")

    assert matches == []


def test_load_chunked_documents_reads_markdown_sources() -> None:
    documents = load_chunked_documents("knowledge_docs")

    assert documents
    assert any("defensive-triage.md" in document.source for document in documents)


def test_vector_store_search_index() -> None:
    index = build_index("knowledge_docs")
    matches = search_index("CVE EPSS probability", index)

    assert matches
    assert any("cve-epss.md" in match.source for match in matches)


def test_configured_knowledge_backend_searches_simple_and_vector() -> None:
    simple_matches = search_configured_knowledge("CVE EPSS probability", backend="simple")
    vector_matches = search_configured_knowledge("CVE EPSS probability", backend="vector")

    assert simple_matches
    assert vector_matches
    assert any("knowledge_docs" in match.source for match in simple_matches)
    assert any("knowledge_docs" in match.source for match in vector_matches)


def test_configured_knowledge_backend_rejects_unknown_value() -> None:
    try:
        configured_knowledge_backend("remote")
    except ValueError as exc:
        assert "chroma" in str(exc)
        assert "simple" in str(exc)
        assert "vector" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_hash_embedding_function_is_deterministic() -> None:
    embeddings = LocalHashEmbeddingFunction()(["CVE EPSS probability", "CVE EPSS probability"])

    assert len(embeddings) == 2
    assert embeddings[0] == embeddings[1]
    assert any(value > 0 for value in embeddings[0])


def test_chroma_backend_reports_missing_optional_dependency(monkeypatch) -> None:
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "chromadb":
            raise ImportError("chromadb unavailable")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    try:
        search_configured_knowledge("CVE EPSS probability", backend="chroma")
    except RuntimeError as exc:
        assert "pip install -e .[vector]" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")
