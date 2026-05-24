from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import app.services.memory_service as memory_service_module
from app.services.memory_service import (
    MemoryService,
    configured_history_backend,
    create_memory_service,
    render_history_csv,
    render_history_json,
    render_history_markdown,
    render_history_summary_json,
    render_history_summary_markdown,
    render_reviews_csv,
    render_reviews_json,
    render_reviews_markdown,
)


def test_memory_service_saves_and_lists_history() -> None:
    db_path = Path("data/history/test_analysis_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="High confidence CVE test",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/test.md",
    )

    records = service.list_history()

    assert len(records) == 1
    assert records[0].command == "analyze-text"
    assert records[0].status == "NEGATIVO"
    assert records[0].model_used == "deterministic-mvp"
    assert records[0].agent_version == "0.1.0"

    db_path.unlink()


def test_memory_service_ids_stay_unique_when_clock_does_not_advance(monkeypatch) -> None:
    db_path = Path("data/history/test_unique_ids.sqlite")
    if db_path.exists():
        db_path.unlink()

    class FrozenDateTime:
        @staticmethod
        def now(tz=None):
            return datetime(2026, 5, 24, 12, 0, 0, tzinfo=tz or UTC)

    monkeypatch.setattr(memory_service_module, "datetime", FrozenDateTime)

    service = MemoryService(db_path)
    first = service.save_analysis(
        command="analyze-text",
        input_summary="First issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/first.md",
    )
    second = service.save_analysis(
        command="analyze-text",
        input_summary="Second issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/second.md",
    )
    first_review = service.save_review(first.analysis_id, reviewer="analyst", decision="approved")
    second_review = service.save_review(second.analysis_id, reviewer="analyst", decision="rejected")

    assert first.analysis_id != second.analysis_id
    assert first_review.review_id != second_review.review_id

    db_path.unlink()


def test_create_memory_service_defaults_to_sqlite(monkeypatch) -> None:
    monkeypatch.delenv("CYBERSEC_AGENT_HISTORY_BACKEND", raising=False)
    monkeypatch.delenv("CYBERSEC_AGENT_DATABASE_URL", raising=False)

    service = create_memory_service(db_path="data/history/test_factory_default.sqlite")

    assert isinstance(service, MemoryService)

    Path("data/history/test_factory_default.sqlite").unlink()


def test_configured_history_backend_selects_postgres_from_database_url(monkeypatch) -> None:
    monkeypatch.delenv("CYBERSEC_AGENT_HISTORY_BACKEND", raising=False)
    monkeypatch.setenv("CYBERSEC_AGENT_DATABASE_URL", "postgresql://example/test")

    assert configured_history_backend() == "postgres"


def test_configured_history_backend_rejects_unknown_value() -> None:
    try:
        configured_history_backend("mysql")
    except ValueError as exc:
        assert "postgres" in str(exc)
        assert "sqlite" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_postgres_memory_service_requires_dsn(monkeypatch) -> None:
    from app.services.postgres_memory_service import PostgresMemoryService

    monkeypatch.delenv("CYBERSEC_AGENT_DATABASE_URL", raising=False)

    try:
        PostgresMemoryService()
    except RuntimeError as exc:
        assert "CYBERSEC_AGENT_DATABASE_URL" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_postgres_memory_service_reports_missing_optional_dependency(monkeypatch) -> None:
    import builtins

    from app.services.postgres_memory_service import PostgresMemoryService

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "psycopg":
            raise ImportError("psycopg unavailable")
        return real_import(name, *args, **kwargs)

    monkeypatch.setenv("CYBERSEC_AGENT_DATABASE_URL", "postgresql://example/test")
    monkeypatch.setattr(builtins, "__import__", fake_import)

    try:
        PostgresMemoryService()
    except RuntimeError as exc:
        assert "pip install -e .[postgres]" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")


def test_render_history_markdown_empty() -> None:
    assert render_history_markdown([]) == "No analysis history found."


def test_render_history_markdown_with_record() -> None:
    db_path = Path("data/history/test_render_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-cve",
        input_summary="CVE-2024-12345",
        status="NEGATIVO",
        priority="MEDIA",
        risk_score=7,
        report_path="reports/generated/cve.md",
    )
    markdown = render_history_markdown(service.list_history())

    assert "# Analysis History" in markdown
    assert "analyze-cve" in markdown
    assert "deterministic-mvp" in markdown
    assert "reports/generated/cve.md" in markdown

    db_path.unlink()


def test_render_history_exports_json_and_csv() -> None:
    db_path = Path("data/history/test_export_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="High severity token=abcdefghi",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/export.md",
    )
    records = service.list_history()

    json_export = render_history_json(records)
    csv_export = render_history_csv(records)

    assert '"history": [' in json_export
    assert "abcdefghi" not in json_export
    assert "token=[REDACTED]" in json_export
    assert csv_export.startswith("analysis_id,created_at,command")
    assert "analyze-text" in csv_export
    assert "abcdefghi" not in csv_export

    db_path.unlink()


def test_memory_service_redacts_secret_from_summary() -> None:
    db_path = Path("data/history/test_redaction_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="Found token=abcdefghi in logs",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/redacted.md",
    )

    record = service.list_history()[0]

    assert "abcdefghi" not in record.input_summary
    assert "token=[REDACTED]" in record.input_summary

    db_path.unlink()


def test_memory_service_filters_history_by_status_and_priority() -> None:
    db_path = Path("data/history/test_filtered_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    high = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Low severity note",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/low.md",
    )

    filtered = service.list_history(status="negativo", priority="alta")

    assert [record.analysis_id for record in filtered] == [high.analysis_id]

    try:
        service.list_history(status="UNKNOWN")
    except ValueError as exc:
        assert "History status filter" in str(exc)
    else:
        raise AssertionError("Expected invalid status filter to fail.")

    db_path.unlink()


def test_memory_service_filters_history_by_min_risk_score() -> None:
    db_path = Path("data/history/test_min_risk_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    high = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Medium severity issue",
        status="NEGATIVO",
        priority="MEDIA",
        risk_score=4,
        report_path="reports/generated/medium.md",
    )

    filtered = service.list_history(min_risk_score=8)

    assert [record.analysis_id for record in filtered] == [high.analysis_id]

    try:
        service.list_history(min_risk_score=21)
    except ValueError as exc:
        assert "Minimum risk score filter" in str(exc)
    else:
        raise AssertionError("Expected invalid minimum risk score filter to fail.")

    db_path.unlink()


def test_memory_service_summarizes_history_metrics() -> None:
    db_path = Path("data/history/test_history_summary.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    high = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Low severity issue",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/low.md",
    )
    service.save_review(high.analysis_id, reviewer="analyst", decision="approved")

    summary = service.summarize_history()
    markdown = render_history_summary_markdown(summary)
    json_export = render_history_summary_json(summary)

    assert summary.total_analyses == 2
    assert summary.total_reviews == 1
    assert summary.pending_reviews == 0
    assert summary.max_risk_score == 9
    assert summary.average_risk_score == 5.0
    assert summary.by_status == {"NEGATIVO": 1, "POSITIVO": 1}
    assert summary.by_priority == {"ALTA": 1, "BAIXA": 1}
    assert summary.by_review_decision == {"approved": 1}
    assert "# History Summary" in markdown
    assert '"total_analyses": 2' in json_export
    assert '"by_review_decision": {' in json_export
    assert "## By Review Decision" in markdown

    db_path.unlink()


def test_memory_service_get_analysis_by_id() -> None:
    db_path = Path("data/history/test_get_analysis.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="Internal note",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=2,
        report_path="reports/generated/get.md",
    )

    loaded = service.get_analysis(saved.analysis_id)

    assert loaded is not None
    assert loaded.analysis_id == saved.analysis_id

    db_path.unlink()


def test_memory_service_purge_older_than() -> None:
    db_path = Path("data/history/test_purge_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="Old note",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/old.md",
    )
    old_created_at = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    with closing(service._connect()) as connection:
        with connection:
            connection.execute(
                "UPDATE analysis_history SET created_at = ? WHERE analysis_id = ?",
                (old_created_at, saved.analysis_id),
            )

    deleted = service.purge_older_than(days=7)

    assert deleted == 1
    assert service.list_history() == []

    db_path.unlink()


def test_memory_service_migrates_existing_history_table() -> None:
    db_path = Path("data/history/test_migration_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    import sqlite3

    with closing(sqlite3.connect(db_path)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE analysis_history (
                    analysis_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    command TEXT NOT NULL,
                    input_summary TEXT NOT NULL,
                    status TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    report_path TEXT NOT NULL,
                    agent_version TEXT NOT NULL
                )
                """
            )

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="Migration note",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/migration.md",
    )

    assert saved.model_used == "deterministic-mvp"
    assert service.list_history()[0].model_used == "deterministic-mvp"

    db_path.unlink()


def test_memory_service_review_workflow() -> None:
    db_path = Path("data/history/test_review_history.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/review.md",
    )

    pending = service.list_pending_reviews()
    assert [record.analysis_id for record in pending] == [saved.analysis_id]

    review = service.save_review(
        analysis_id=saved.analysis_id,
        reviewer="analyst",
        decision="approved",
        notes="Validated in lab token=abcdefghi",
    )

    assert review.decision == "approved"
    assert "abcdefghi" not in review.notes
    assert service.list_pending_reviews() == []
    assert service.list_reviews(analysis_id=saved.analysis_id)[0].review_id == review.review_id
    assert "# Human Review Records" in render_reviews_markdown([review])

    db_path.unlink()


def test_memory_service_filters_reviews_by_decision() -> None:
    db_path = Path("data/history/test_review_decision_filter.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    approved_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Approved issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/approved.md",
    )
    rejected_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Rejected issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/rejected.md",
    )
    approved = service.save_review(approved_analysis.analysis_id, reviewer="analyst", decision="approved")
    service.save_review(rejected_analysis.analysis_id, reviewer="analyst", decision="rejected")

    filtered = service.list_reviews(decision="approved")

    assert [record.review_id for record in filtered] == [approved.review_id]

    try:
        service.list_reviews(decision="unknown")
    except ValueError as exc:
        assert "Review decision" in str(exc)
    else:
        raise AssertionError("Expected invalid decision filter to fail.")

    db_path.unlink()


def test_render_review_exports_json_and_csv() -> None:
    db_path = Path("data/history/test_review_export.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/review-export.md",
    )
    service.save_review(
        analysis_id=saved.analysis_id,
        reviewer="analyst",
        decision="approved",
        notes="Reviewed token=abcdefghi",
    )
    records = service.list_reviews(analysis_id=saved.analysis_id)

    json_export = render_reviews_json(records)
    csv_export = render_reviews_csv(records)

    assert '"reviews": [' in json_export
    assert "approved" in json_export
    assert "abcdefghi" not in json_export
    assert csv_export.startswith("review_id,analysis_id,created_at")
    assert "analyst" in csv_export
    assert "abcdefghi" not in csv_export

    db_path.unlink()


def test_memory_service_rejects_invalid_review_decision() -> None:
    db_path = Path("data/history/test_review_invalid.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/review.md",
    )

    try:
        service.save_review(saved.analysis_id, reviewer="analyst", decision="maybe")
    except ValueError as exc:
        assert "approved" in str(exc)
    else:
        raise AssertionError("Expected invalid decision to fail.")

    db_path.unlink()
