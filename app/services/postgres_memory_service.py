from __future__ import annotations

import os
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.services.memory_service import (
    VALID_HISTORY_PRIORITIES,
    VALID_HISTORY_STATUSES,
    VALID_REVIEW_DECISIONS,
    HistoryRecord,
    HistorySummary,
    ReviewRecord,
    _normalize_optional_filter,
    _normalize_optional_min_risk_score,
    _record_from_row,
    _review_from_row,
    _summarize,
)


@dataclass(frozen=True, slots=True)
class PostgresConfig:
    dsn: str


class PostgresMemoryService:
    def __init__(self, dsn: str | None = None) -> None:
        self.config = PostgresConfig(dsn=dsn or _postgres_dsn())
        self._initialize()

    def save_analysis(
        self,
        command: str,
        input_summary: str,
        status: str,
        priority: str,
        risk_score: int,
        report_path: Path | str,
        model_used: str = "deterministic-mvp",
        agent_version: str = "0.1.0",
    ) -> HistoryRecord:
        created_at = datetime.now(UTC).isoformat()
        analysis_id = f"analysis-{datetime.now(UTC).strftime('%Y%m%d%H%M%S%f')}"
        record = HistoryRecord(
            analysis_id=analysis_id,
            created_at=created_at,
            command=command,
            input_summary=_summarize(input_summary),
            status=status,
            priority=priority,
            risk_score=risk_score,
            report_path=str(report_path),
            model_used=model_used,
            agent_version=agent_version,
        )
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO analysis_history (
                        analysis_id,
                        created_at,
                        command,
                        input_summary,
                        status,
                        priority,
                        risk_score,
                        report_path,
                        model_used,
                        agent_version
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        record.analysis_id,
                        record.created_at,
                        record.command,
                        record.input_summary,
                        record.status,
                        record.priority,
                        record.risk_score,
                        record.report_path,
                        record.model_used,
                        record.agent_version,
                    ),
                )
        return record

    def list_history(
        self,
        limit: int = 10,
        status: str | None = None,
        priority: str | None = None,
        min_risk_score: int | None = None,
    ) -> list[HistoryRecord]:
        normalized_status = _normalize_optional_filter(status, VALID_HISTORY_STATUSES, "status")
        normalized_priority = _normalize_optional_filter(priority, VALID_HISTORY_PRIORITIES, "priority")
        normalized_min_risk_score = _normalize_optional_min_risk_score(min_risk_score)
        where_clauses: list[str] = []
        params: list[object] = []
        if normalized_status:
            where_clauses.append("status = %s")
            params.append(normalized_status)
        if normalized_priority:
            where_clauses.append("priority = %s")
            params.append(normalized_priority)
        if normalized_min_risk_score is not None:
            where_clauses.append("risk_score >= %s")
            params.append(normalized_min_risk_score)
        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        params.append(limit)

        with closing(self._connect()) as connection:
            rows = connection.execute(
                f"""
                SELECT analysis_id, created_at, command, input_summary, status, priority, risk_score, report_path, model_used, agent_version
                FROM analysis_history
                {where_sql}
                ORDER BY created_at DESC
                LIMIT %s
                """,
                tuple(params),
            ).fetchall()
        return [_record_from_row(row) for row in rows]

    def get_analysis(self, analysis_id: str) -> HistoryRecord | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT analysis_id, created_at, command, input_summary, status, priority, risk_score, report_path, model_used, agent_version
                FROM analysis_history
                WHERE analysis_id = %s
                """,
                (analysis_id,),
            ).fetchone()
        return _record_from_row(row) if row else None

    def purge_older_than(self, days: int) -> int:
        if days < 1:
            raise ValueError("Retention period must be at least one day.")

        cutoff = datetime.now(UTC) - timedelta(days=days)
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    DELETE FROM analysis_history
                    WHERE created_at < %s
                    """,
                    (cutoff.isoformat(),),
                )
                return int(cursor.rowcount or 0)

    def save_review(
        self,
        analysis_id: str,
        reviewer: str,
        decision: str,
        notes: str = "",
    ) -> ReviewRecord:
        if self.get_analysis(analysis_id) is None:
            raise ValueError(f"Analysis not found: {analysis_id}")
        normalized_decision = _normalize_decision(decision)
        created_at = datetime.now(UTC).isoformat()
        review_id = f"review-{datetime.now(UTC).strftime('%Y%m%d%H%M%S%f')}"
        record = ReviewRecord(
            review_id=review_id,
            analysis_id=analysis_id,
            created_at=created_at,
            reviewer=_summarize(reviewer, limit=80),
            decision=normalized_decision,
            notes=_summarize(notes, limit=500),
        )
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO analysis_reviews (
                        review_id,
                        analysis_id,
                        created_at,
                        reviewer,
                        decision,
                        notes
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        record.review_id,
                        record.analysis_id,
                        record.created_at,
                        record.reviewer,
                        record.decision,
                        record.notes,
                    ),
                )
        return record

    def list_reviews(
        self,
        analysis_id: str | None = None,
        limit: int = 20,
        decision: str | None = None,
    ) -> list[ReviewRecord]:
        normalized_decision = _normalize_optional_decision(decision)
        where_clauses: list[str] = []
        params: list[object] = []
        if analysis_id:
            where_clauses.append("analysis_id = %s")
            params.append(analysis_id)
        if normalized_decision:
            where_clauses.append("decision = %s")
            params.append(normalized_decision)
        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        params.append(limit)

        with closing(self._connect()) as connection:
            rows = connection.execute(
                f"""
                SELECT review_id, analysis_id, created_at, reviewer, decision, notes
                FROM analysis_reviews
                {where_sql}
                ORDER BY created_at DESC
                LIMIT %s
                """,
                tuple(params),
            ).fetchall()
        return [_review_from_row(row) for row in rows]

    def list_pending_reviews(self, limit: int = 20) -> list[HistoryRecord]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT h.analysis_id, h.created_at, h.command, h.input_summary, h.status, h.priority, h.risk_score,
                       h.report_path, h.model_used, h.agent_version
                FROM analysis_history h
                WHERE (h.status = 'INCONCLUSIVO' OR h.priority IN ('ALTA', 'CRITICA'))
                  AND NOT EXISTS (
                    SELECT 1
                    FROM analysis_reviews r
                    WHERE r.analysis_id = h.analysis_id
                  )
                ORDER BY h.created_at DESC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        return [_record_from_row(row) for row in rows]

    def summarize_history(self) -> HistorySummary:
        with closing(self._connect()) as connection:
            total_analyses = int(connection.execute("SELECT COUNT(*) FROM analysis_history").fetchone()[0])
            total_reviews = int(connection.execute("SELECT COUNT(*) FROM analysis_reviews").fetchone()[0])
            pending_reviews = int(
                connection.execute(
                    """
                    SELECT COUNT(*)
                    FROM analysis_history h
                    WHERE (h.status = 'INCONCLUSIVO' OR h.priority IN ('ALTA', 'CRITICA'))
                      AND NOT EXISTS (
                        SELECT 1
                        FROM analysis_reviews r
                        WHERE r.analysis_id = h.analysis_id
                      )
                    """
                ).fetchone()[0]
            )
            score_row = connection.execute(
                """
                SELECT COALESCE(MAX(risk_score), 0), COALESCE(AVG(risk_score), 0)
                FROM analysis_history
                """
            ).fetchone()
            status_rows = connection.execute(
                """
                SELECT status, COUNT(*)
                FROM analysis_history
                GROUP BY status
                ORDER BY status
                """
            ).fetchall()
            priority_rows = connection.execute(
                """
                SELECT priority, COUNT(*)
                FROM analysis_history
                GROUP BY priority
                ORDER BY priority
                """
            ).fetchall()
            review_decision_rows = connection.execute(
                """
                SELECT decision, COUNT(*)
                FROM analysis_reviews
                GROUP BY decision
                ORDER BY decision
                """
            ).fetchall()
        return HistorySummary(
            total_analyses=total_analyses,
            total_reviews=total_reviews,
            pending_reviews=pending_reviews,
            max_risk_score=int(score_row[0]),
            average_risk_score=round(float(score_row[1]), 2),
            by_status={str(row[0]): int(row[1]) for row in status_rows},
            by_priority={str(row[0]): int(row[1]) for row in priority_rows},
            by_review_decision={str(row[0]): int(row[1]) for row in review_decision_rows},
        )

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analysis_history (
                        analysis_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        command TEXT NOT NULL,
                        input_summary TEXT NOT NULL,
                        status TEXT NOT NULL,
                        priority TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        report_path TEXT NOT NULL,
                        model_used TEXT NOT NULL DEFAULT 'deterministic-mvp',
                        agent_version TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analysis_reviews (
                        review_id TEXT PRIMARY KEY,
                        analysis_id TEXT NOT NULL REFERENCES analysis_history (analysis_id),
                        created_at TEXT NOT NULL,
                        reviewer TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        notes TEXT NOT NULL
                    )
                    """
                )

    def _connect(self) -> Any:
        psycopg = _psycopg()
        return psycopg.connect(self.config.dsn)


def _postgres_dsn() -> str:
    dsn = os.getenv("CYBERSEC_AGENT_DATABASE_URL", "").strip()
    if not dsn:
        raise RuntimeError("PostgreSQL history backend requires CYBERSEC_AGENT_DATABASE_URL to be set.")
    return dsn


def _psycopg() -> Any:
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL history backend requires installing the optional dependency: pip install -e .[postgres]"
        ) from exc
    return psycopg


def _normalize_decision(value: str) -> str:
    normalized = value.strip().lower().replace("_", "-")
    if normalized not in VALID_REVIEW_DECISIONS:
        raise ValueError("Review decision must be one of: approved, rejected, needs-changes.")
    return normalized


def _normalize_optional_decision(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return _normalize_decision(value)
