from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class AnalysisResult:
    finding_id: str
    status: str
    risk_level: str
    risk_score: int
    summary: str
    impact: str
    evidence_review: str
    recommendations: list[str]
    limitations: list[str]
    requires_human_review: bool
    references: list[str] = field(default_factory=list)
    score_explanation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "status": self.status,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "impact": self.impact,
            "evidence_review": self.evidence_review,
            "recommendations": self.recommendations,
            "limitations": self.limitations,
            "requires_human_review": self.requires_human_review,
            "references": self.references,
            "score_explanation": self.score_explanation,
        }
