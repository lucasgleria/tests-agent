from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.agents.guardrails import sanitize_user_text

VALID_SEVERITIES = {"low", "medium", "high", "critical", "unknown"}
VALID_EXPOSURES = {"internal", "restricted", "internet", "unknown"}
VALID_CONFIDENCE = {"low", "medium", "high", "unknown"}
VALID_CRITICALITY = {"low", "medium", "high", "critical", "unknown"}
VALID_SENSITIVITY = {"low", "medium", "high", "critical", "unknown"}


class ValidationError(ValueError):
    """Raised when user-provided finding data is invalid."""


def _normalize(value: Any, default: str = "unknown") -> str:
    if value is None:
        return default
    return str(value).strip().lower() or default


def _list_of_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValidationError("Expected a string or list of strings.")


def _infer_text_fields(text: str) -> dict[str, Any]:
    lowered = text.lower()
    cve_ids = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text, flags=re.IGNORECASE)))
    mentions_secret = any(term in lowered for term in ("api_key", "token", "secret", "password", "[redacted]"))

    if "critical" in lowered or "critica" in lowered or "crítica" in lowered:
        severity = "critical"
    elif "high" in lowered or "alta" in lowered or cve_ids or "outdated" in lowered or mentions_secret:
        severity = "high"
    elif "medium" in lowered or "media" in lowered or "média" in lowered:
        severity = "medium"
    elif "low" in lowered or "baixa" in lowered or "optional" in lowered:
        severity = "low"
    else:
        severity = "unknown"

    if "internet-facing" in lowered or "internet facing" in lowered or "public" in lowered:
        exposure = "internet"
    elif "restricted" in lowered:
        exposure = "restricted"
    elif "internal" in lowered:
        exposure = "internal"
    else:
        exposure = "unknown"

    if "high confidence" in lowered or mentions_secret:
        confidence = "high"
    elif "low confidence" in lowered:
        confidence = "low"
    elif "confidence" in lowered:
        confidence = "medium"
    else:
        confidence = "unknown"

    return {
        "severity": severity,
        "asset_exposure": exposure,
        "confidence": confidence,
        "cve_ids": cve_ids,
        "data_sensitivity": "high" if mentions_secret else "unknown",
    }


@dataclass(slots=True)
class Finding:
    id: str
    title: str
    description: str
    source: str = "manual"
    affected_asset: str = "unknown"
    asset_exposure: str = "unknown"
    severity: str = "unknown"
    confidence: str = "unknown"
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    evidence: str = ""
    business_criticality: str = "unknown"
    data_sensitivity: str = "unknown"
    epss_score: float | None = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        if not isinstance(data, dict):
            raise ValidationError("Finding input must be an object.")

        title = sanitize_user_text(str(data.get("title", "")))
        description = sanitize_user_text(str(data.get("description", "")))
        if not title:
            raise ValidationError("Finding title is required.")
        if not description:
            raise ValidationError("Finding description is required.")

        finding = cls(
            id=str(data.get("id") or f"finding-{datetime.now(UTC).timestamp():.0f}"),
            title=title,
            description=description,
            source=sanitize_user_text(str(data.get("source") or "manual")),
            affected_asset=sanitize_user_text(str(data.get("affected_asset") or "unknown")),
            asset_exposure=_normalize(data.get("asset_exposure")),
            severity=_normalize(data.get("severity")),
            confidence=_normalize(data.get("confidence")),
            cve_ids=[sanitize_user_text(item) for item in _list_of_strings(data.get("cve_ids"))],
            cwe_ids=[sanitize_user_text(item) for item in _list_of_strings(data.get("cwe_ids"))],
            evidence=sanitize_user_text(str(data.get("evidence") or "")),
            business_criticality=_normalize(data.get("business_criticality")),
            data_sensitivity=_normalize(data.get("data_sensitivity")),
            epss_score=_optional_float(data.get("epss_score")),
            created_at=str(data.get("created_at") or datetime.now(UTC).isoformat()),
        )
        finding.validate()
        return finding

    @classmethod
    def from_text(cls, text: str) -> Finding:
        cleaned = sanitize_user_text(text)
        if not cleaned:
            raise ValidationError("Text finding cannot be empty.")
        inferred = _infer_text_fields(cleaned)
        return cls(
            id=f"text-{datetime.now(UTC).timestamp():.0f}",
            title="Manual text finding",
            description=cleaned,
            source="manual-text",
            severity=inferred["severity"],
            asset_exposure=inferred["asset_exposure"],
            confidence=inferred["confidence"],
            cve_ids=inferred["cve_ids"],
            data_sensitivity=inferred["data_sensitivity"],
            evidence=cleaned,
        )

    def validate(self) -> None:
        choices = {
            "severity": (self.severity, VALID_SEVERITIES),
            "asset_exposure": (self.asset_exposure, VALID_EXPOSURES),
            "confidence": (self.confidence, VALID_CONFIDENCE),
            "business_criticality": (self.business_criticality, VALID_CRITICALITY),
            "data_sensitivity": (self.data_sensitivity, VALID_SENSITIVITY),
        }
        for field_name, (value, valid_values) in choices.items():
            if value not in valid_values:
                raise ValidationError(
                    f"Invalid {field_name}: {value}. Expected one of: {', '.join(sorted(valid_values))}."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "source": self.source,
            "affected_asset": self.affected_asset,
            "asset_exposure": self.asset_exposure,
            "severity": self.severity,
            "confidence": self.confidence,
            "cve_ids": self.cve_ids,
            "cwe_ids": self.cwe_ids,
            "evidence": self.evidence,
            "business_criticality": self.business_criticality,
            "data_sensitivity": self.data_sensitivity,
            "epss_score": self.epss_score,
            "created_at": self.created_at,
        }


def _optional_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("epss_score must be a number between 0 and 1.") from exc
    if parsed < 0 or parsed > 1:
        raise ValidationError("epss_score must be a number between 0 and 1.")
    return parsed
