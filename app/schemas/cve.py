from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class CVEInfo:
    cve_id: str
    description: str
    severity: str = "unknown"
    cvss_score: float | None = None
    source: str = "unknown"
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "source": self.source,
            "references": self.references,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CVEInfo:
        return cls(
            cve_id=str(data["cve_id"]).upper(),
            description=str(data.get("description") or "No description available."),
            severity=str(data.get("severity") or "unknown").lower(),
            cvss_score=_optional_float(data.get("cvss_score")),
            source=str(data.get("source") or "unknown"),
            references=[str(item) for item in data.get("references", [])],
        )


def _optional_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    return float(value)
