from app.schemas.finding import Finding
from app.tools.risk_scoring import calculate_priority


def test_high_internet_facing_cve_is_high_or_critical() -> None:
    finding = Finding.from_dict(
        {
            "id": "t1",
            "title": "Vulnerable component",
            "description": "Internet-facing component with a known CVE.",
            "severity": "high",
            "asset_exposure": "internet",
            "business_criticality": "high",
            "data_sensitivity": "medium",
            "confidence": "high",
            "cve_ids": ["CVE-2024-0001"],
        }
    )

    result = calculate_priority(finding)

    assert result.status == "NEGATIVO"
    assert result.level in {"ALTA", "CRITICA"}
    assert result.score >= 8
    assert result.explanation


def test_low_internal_finding_is_positive() -> None:
    finding = Finding.from_dict(
        {
            "id": "t2",
            "title": "Low severity header recommendation",
            "description": "Missing optional hardening header on an internal app.",
            "severity": "low",
            "asset_exposure": "internal",
            "business_criticality": "low",
            "data_sensitivity": "low",
            "confidence": "medium",
        }
    )

    result = calculate_priority(finding)

    assert result.status == "POSITIVO"
    assert result.level == "BAIXA"


def test_missing_context_is_inconclusive() -> None:
    finding = Finding.from_dict(
        {
            "id": "t3",
            "title": "Unclear finding",
            "description": "Something may be wrong.",
        }
    )

    result = calculate_priority(finding)

    assert result.status == "INCONCLUSIVO"
    assert result.inconclusive is True


def test_epss_score_contributes_to_priority_explanation() -> None:
    finding = Finding.from_dict(
        {
            "id": "t4",
            "title": "EPSS scoring",
            "description": "Known CVE with EPSS probability.",
            "severity": "medium",
            "cve_ids": ["CVE-2024-0001"],
            "epss_score": 0.2,
        }
    )

    result = calculate_priority(finding)

    assert result.score == 6
    assert any("EPSS probability 0.2000 contributed 2 point(s)." == item for item in result.explanation)
