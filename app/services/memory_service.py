from __future__ import annotations

import csv
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from uuid import uuid4

from app.agents.guardrails import redact_secrets
from app.services.env_loader import load_project_env

DEFAULT_HISTORY_DB = Path("data/history/analysis_history.sqlite")
VALID_HISTORY_STATUSES = {"POSITIVO", "NEGATIVO", "INCONCLUSIVO"}
VALID_HISTORY_PRIORITIES = {"BAIXA", "MEDIA", "ALTA", "CRITICA"}
VALID_REVIEW_DECISIONS = {"approved", "rejected", "needs-changes"}
VALID_HISTORY_BACKENDS = {"sqlite", "postgres"}

load_project_env()


def _new_record_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex}"


@dataclass(frozen=True, slots=True)
class HistoryRecord:
    analysis_id: str
    created_at: str
    command: str
    input_summary: str
    status: str
    priority: str
    risk_score: int
    report_path: str
    model_used: str
    agent_version: str


@dataclass(frozen=True, slots=True)
class ReviewRecord:
    review_id: str
    analysis_id: str
    created_at: str
    reviewer: str
    decision: str
    notes: str


@dataclass(frozen=True, slots=True)
class HistorySummary:
    total_analyses: int
    total_reviews: int
    pending_reviews: int
    max_risk_score: int
    average_risk_score: float
    by_status: dict[str, int]
    by_priority: dict[str, int]
    by_review_decision: dict[str, int]


def configured_history_backend(value: str | None = None) -> str:
    raw_value = value if value is not None else os.getenv("CYBERSEC_AGENT_HISTORY_BACKEND", "")
    backend = raw_value.strip().lower()
    if not backend:
        backend = "postgres" if os.getenv("CYBERSEC_AGENT_DATABASE_URL") else "sqlite"
    if backend not in VALID_HISTORY_BACKENDS:
        allowed = ", ".join(sorted(VALID_HISTORY_BACKENDS))
        raise ValueError(f"History backend must be one of: {allowed}.")
    return backend


def create_memory_service(
    backend: str | None = None,
    db_path: Path | str = DEFAULT_HISTORY_DB,
):
    selected = configured_history_backend(backend)
    if selected == "sqlite":
        return MemoryService(db_path=db_path)

    from app.services.postgres_memory_service import PostgresMemoryService

    return PostgresMemoryService()


class MemoryService:
    def __init__(self, db_path: Path | str = DEFAULT_HISTORY_DB) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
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
        analysis_id = _new_record_id("analysis")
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
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            where_clauses.append("status = ?")
            params.append(normalized_status)
        if normalized_priority:
            where_clauses.append("priority = ?")
            params.append(normalized_priority)
        if normalized_min_risk_score is not None:
            where_clauses.append("risk_score >= ?")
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
                LIMIT ?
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
                WHERE analysis_id = ?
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
                    WHERE created_at < ?
                    """,
                    (cutoff.isoformat(),),
                )
                return cursor.rowcount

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
        review_id = _new_record_id("review")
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
                    VALUES (?, ?, ?, ?, ?, ?)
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
            where_clauses.append("analysis_id = ?")
            params.append(analysis_id)
        if normalized_decision:
            where_clauses.append("decision = ?")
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
                LIMIT ?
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
                LIMIT ?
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
                columns = {
                    row[1]
                    for row in connection.execute("PRAGMA table_info(analysis_history)").fetchall()
                }
                if "model_used" not in columns:
                    connection.execute(
                        "ALTER TABLE analysis_history ADD COLUMN model_used TEXT NOT NULL DEFAULT 'deterministic-mvp'"
                    )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analysis_reviews (
                        review_id TEXT PRIMARY KEY,
                        analysis_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        reviewer TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        notes TEXT NOT NULL,
                        FOREIGN KEY (analysis_id) REFERENCES analysis_history (analysis_id)
                    )
                    """
                )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)


def render_history_markdown(records: list[HistoryRecord]) -> str:
    if not records:
        return "No analysis history found."

    rows = "\n".join(
        f"| {record.created_at} | {record.command} | {record.status} | {record.priority} | "
        f"{record.risk_score} | {record.model_used} | {record.agent_version} | {record.report_path} |"
        for record in records
    )
    return f"""# Analysis History

| Created At | Command | Status | Priority | Risk Score | Model | Agent Version | Report |
| --- | --- | --- | --- | --- | --- | --- | --- |
{rows}
"""


def history_records_to_dicts(records: list[HistoryRecord]) -> list[dict[str, str | int]]:
    return [
        {
            "analysis_id": record.analysis_id,
            "created_at": record.created_at,
            "command": record.command,
            "input_summary": record.input_summary,
            "status": record.status,
            "priority": record.priority,
            "risk_score": record.risk_score,
            "report_path": record.report_path,
            "model_used": record.model_used,
            "agent_version": record.agent_version,
        }
        for record in records
    ]


def render_history_json(records: list[HistoryRecord]) -> str:
    return json.dumps({"history": history_records_to_dicts(records)}, indent=2, ensure_ascii=False)


def render_history_csv(records: list[HistoryRecord]) -> str:
    columns = [
        "analysis_id",
        "created_at",
        "command",
        "input_summary",
        "status",
        "priority",
        "risk_score",
        "report_path",
        "model_used",
        "agent_version",
    ]
    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(history_records_to_dicts(records))
    return buffer.getvalue()


def history_summary_to_dict(summary: HistorySummary) -> dict[str, object]:
    return {
        "total_analyses": summary.total_analyses,
        "total_reviews": summary.total_reviews,
        "pending_reviews": summary.pending_reviews,
        "max_risk_score": summary.max_risk_score,
        "average_risk_score": summary.average_risk_score,
        "by_status": summary.by_status,
        "by_priority": summary.by_priority,
        "by_review_decision": summary.by_review_decision,
    }


def render_history_summary_json(summary: HistorySummary) -> str:
    return json.dumps({"summary": history_summary_to_dict(summary)}, indent=2, ensure_ascii=False)


def render_history_summary_markdown(summary: HistorySummary) -> str:
    status_rows = "\n".join(f"- {status}: {count}" for status, count in summary.by_status.items()) or "- none: 0"
    priority_rows = "\n".join(f"- {priority}: {count}" for priority, count in summary.by_priority.items()) or "- none: 0"
    review_rows = (
        "\n".join(f"- {decision}: {count}" for decision, count in summary.by_review_decision.items()) or "- none: 0"
    )
    return f"""# History Summary

Total analyses: {summary.total_analyses}
Total reviews: {summary.total_reviews}
Pending reviews: {summary.pending_reviews}
Max risk score: {summary.max_risk_score}
Average risk score: {summary.average_risk_score}

## By Status

{status_rows}

## By Priority

{priority_rows}

## By Review Decision

{review_rows}
"""


def render_reviews_markdown(records: list[ReviewRecord]) -> str:
    if not records:
        return "No review records found."

    rows = "\n".join(
        f"| {record.created_at} | {record.analysis_id} | {record.reviewer} | {record.decision} | {record.notes} |"
        for record in records
    )
    return f"""# Human Review Records

| Created At | Analysis ID | Reviewer | Decision | Notes |
| --- | --- | --- | --- | --- |
{rows}
"""


def review_records_to_dicts(records: list[ReviewRecord]) -> list[dict[str, str]]:
    return [
        {
            "review_id": record.review_id,
            "analysis_id": record.analysis_id,
            "created_at": record.created_at,
            "reviewer": record.reviewer,
            "decision": record.decision,
            "notes": record.notes,
        }
        for record in records
    ]


def render_reviews_json(records: list[ReviewRecord]) -> str:
    return json.dumps({"reviews": review_records_to_dicts(records)}, indent=2, ensure_ascii=False)


def render_reviews_csv(records: list[ReviewRecord]) -> str:
    columns = ["review_id", "analysis_id", "created_at", "reviewer", "decision", "notes"]
    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(review_records_to_dicts(records))
    return buffer.getvalue()


def _record_from_row(row: tuple) -> HistoryRecord:
    return HistoryRecord(
        analysis_id=row[0],
        created_at=row[1],
        command=row[2],
        input_summary=row[3],
        status=row[4],
        priority=row[5],
        risk_score=row[6],
        report_path=row[7],
        model_used=row[8],
        agent_version=row[9],
    )


def _review_from_row(row: tuple) -> ReviewRecord:
    return ReviewRecord(
        review_id=row[0],
        analysis_id=row[1],
        created_at=row[2],
        reviewer=row[3],
        decision=row[4],
        notes=row[5],
    )


def _summarize(value: str, limit: int = 180) -> str:
    compact = " ".join(redact_secrets(value).split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3].rstrip() + "..."


def _normalize_decision(value: str) -> str:
    normalized = value.strip().lower().replace("_", "-")
    if normalized not in VALID_REVIEW_DECISIONS:
        raise ValueError("Review decision must be one of: approved, rejected, needs-changes.")
    return normalized


def _normalize_optional_decision(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return _normalize_decision(value)


def _normalize_optional_min_risk_score(value: int | None) -> int | None:
    if value is None:
        return None
    score = int(value)
    if score < 0 or score > 20:
        raise ValueError("Minimum risk score filter must be between 0 and 20.")
    return score


def _normalize_optional_filter(value: str | None, valid: set[str], label: str) -> str | None:
    if value is None or value == "":
        return None
    normalized = value.strip().upper()
    if normalized not in valid:
        allowed = ", ".join(sorted(valid))
        raise ValueError(f"History {label} filter must be one of: {allowed}.")
    return normalized
