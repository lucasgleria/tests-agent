from __future__ import annotations

from dataclasses import dataclass

from app.schemas.finding import Finding
from app.tools.epss_lookup import epss_points

SEVERITY_POINTS = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "unknown": 0,
}
EXPOSURE_POINTS = {
    "internal": 1,
    "restricted": 2,
    "internet": 3,
    "unknown": 0,
}
CRITICALITY_POINTS = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "unknown": 0,
}
SENSITIVITY_POINTS = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
    "unknown": 0,
}
CONFIDENCE_POINTS = {
    "low": -1,
    "medium": 0,
    "high": 1,
    "unknown": 0,
}


@dataclass(frozen=True, slots=True)
class RiskScore:
    score: int
    level: str
    status: str
    explanation: list[str]
    inconclusive: bool


def classify_score(score: int) -> str:
    if score <= 4:
        return "BAIXA"
    if score <= 7:
        return "MEDIA"
    if score <= 10:
        return "ALTA"
    return "CRITICA"


def calculate_priority(finding: Finding) -> RiskScore:
    explanation: list[str] = []
    score = 0

    severity_points = SEVERITY_POINTS[finding.severity]
    score += severity_points
    explanation.append(f"Severity '{finding.severity}' contributed {severity_points} point(s).")

    exposure_points = EXPOSURE_POINTS[finding.asset_exposure]
    score += exposure_points
    explanation.append(f"Asset exposure '{finding.asset_exposure}' contributed {exposure_points} point(s).")

    criticality_points = CRITICALITY_POINTS[finding.business_criticality]
    score += criticality_points
    explanation.append(
        f"Business criticality '{finding.business_criticality}' contributed {criticality_points} point(s)."
    )

    sensitivity_points = SENSITIVITY_POINTS[finding.data_sensitivity]
    score += sensitivity_points
    explanation.append(f"Data sensitivity '{finding.data_sensitivity}' contributed {sensitivity_points} point(s).")

    cve_points = 2 if finding.cve_ids else 0
    score += cve_points
    explanation.append(f"CVE evidence contributed {cve_points} point(s).")

    confidence_points = CONFIDENCE_POINTS[finding.confidence]
    score += confidence_points
    explanation.append(f"Evidence confidence '{finding.confidence}' adjusted score by {confidence_points}.")

    exploitation_points = epss_points(finding.epss_score)
    score += exploitation_points
    if finding.epss_score is None:
        explanation.append("EPSS was unavailable and contributed 0 point(s).")
    else:
        explanation.append(
            f"EPSS probability {finding.epss_score:.4f} contributed {exploitation_points} point(s)."
        )

    score = max(score, 0)
    level = classify_score(score)
    insufficient_context = (
        finding.severity == "unknown"
        and finding.asset_exposure == "unknown"
        and not finding.cve_ids
        and not finding.evidence.strip()
    )
    if insufficient_context:
        return RiskScore(
            score=score,
            level="MEDIA",
            status="INCONCLUSIVO",
            explanation=explanation + ["The finding lacks enough technical context for a confident decision."],
            inconclusive=True,
        )

    status = "POSITIVO" if level == "BAIXA" else "NEGATIVO"
    return RiskScore(score=score, level=level, status=status, explanation=explanation, inconclusive=False)
