from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.schemas.analysis import AnalysisResult


@dataclass(slots=True)
class Report:
    report_id: str
    project_name: str
    executive_summary: str
    total_findings: int
    positive_count: int
    negative_count: int
    inconclusive_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    findings: list[AnalysisResult]
    final_recommendations: list[str]
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @classmethod
    def from_results(
        cls,
        results: list[AnalysisResult],
        project_name: str = "CyberSec Analyst Agent",
    ) -> Report:
        total = len(results)
        positive = sum(1 for result in results if result.status == "POSITIVO")
        negative = sum(1 for result in results if result.status == "NEGATIVO")
        inconclusive = sum(1 for result in results if result.status == "INCONCLUSIVO")
        critical = sum(1 for result in results if result.risk_level == "CRITICA")
        high = sum(1 for result in results if result.risk_level == "ALTA")
        medium = sum(1 for result in results if result.risk_level == "MEDIA")
        low = sum(1 for result in results if result.risk_level == "BAIXA")

        if critical or high:
            summary = "Relevant security risks were identified and should be prioritized."
        elif inconclusive:
            summary = "Some findings need more context before a confident decision."
        else:
            summary = "No high-priority risk was identified from the provided data."

        final_recommendations = [
            "Review high and critical findings first.",
            "Validate findings with human review before production changes.",
            "Re-run analysis after remediation to confirm risk reduction.",
        ]

        return cls(
            report_id=f"report-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}",
            project_name=project_name,
            executive_summary=summary,
            total_findings=total,
            positive_count=positive,
            negative_count=negative,
            inconclusive_count=inconclusive,
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            findings=results,
            final_recommendations=final_recommendations,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "project_name": self.project_name,
            "executive_summary": self.executive_summary,
            "total_findings": self.total_findings,
            "positive_count": self.positive_count,
            "negative_count": self.negative_count,
            "inconclusive_count": self.inconclusive_count,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "findings": [finding.to_dict() for finding in self.findings],
            "final_recommendations": self.final_recommendations,
            "generated_at": self.generated_at,
        }
