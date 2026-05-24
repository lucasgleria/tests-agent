from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class EPSSInfo:
    cve_id: str
    score: float | None
    percentile: float | None = None
    source: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "score": self.score,
            "percentile": self.percentile,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EPSSInfo:
        return cls(
            cve_id=str(data["cve_id"]).upper(),
            score=_optional_float(data.get("score")),
            percentile=_optional_float(data.get("percentile")),
            source=str(data.get("source") or "unknown"),
        )


def _optional_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    return float(value)
