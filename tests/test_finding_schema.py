import pytest

from app.schemas.finding import Finding, ValidationError


def test_finding_requires_title_and_description() -> None:
    with pytest.raises(ValidationError):
        Finding.from_dict({"title": "", "description": "x"})

    with pytest.raises(ValidationError):
        Finding.from_dict({"title": "x", "description": ""})


def test_finding_rejects_invalid_choice() -> None:
    with pytest.raises(ValidationError):
        Finding.from_dict(
            {
                "title": "Invalid severity",
                "description": "Invalid severity should not validate.",
                "severity": "severe",
            }
        )


def test_text_finding_preserves_input_as_evidence() -> None:
    finding = Finding.from_text("Observed weak TLS configuration.")

    assert finding.title == "Manual text finding"
    assert finding.evidence == "Observed weak TLS configuration."


def test_text_finding_infers_common_security_fields() -> None:
    finding = Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service.")

    assert finding.severity == "high"
    assert finding.asset_exposure == "internet"
    assert finding.confidence == "high"
    assert finding.cve_ids == ["CVE-2024-12345"]


def test_finding_accepts_valid_epss_score() -> None:
    finding = Finding.from_dict(
        {
            "title": "EPSS finding",
            "description": "Finding with EPSS score.",
            "epss_score": "0.42",
        }
    )

    assert finding.epss_score == 0.42


def test_finding_rejects_invalid_epss_score() -> None:
    with pytest.raises(ValidationError):
        Finding.from_dict(
            {
                "title": "Invalid EPSS",
                "description": "Finding with invalid EPSS score.",
                "epss_score": "2",
            }
        )


def test_finding_redacts_secrets_on_input() -> None:
    finding = Finding.from_dict(
        {
            "title": "Leaked token",
            "description": "Found token=abcdefghi in scanner output.",
            "evidence": "Authorization: Bearer secretbearer123",
        }
    )

    assert "abcdefghi" not in finding.description
    assert "secretbearer123" not in finding.evidence
    assert "[REDACTED]" in finding.description


def test_text_finding_treats_redacted_secret_as_sensitive() -> None:
    finding = Finding.from_text("Found api_key=abc123456789 in logs")

    assert finding.severity == "high"
    assert finding.confidence == "high"
    assert finding.data_sensitivity == "high"
