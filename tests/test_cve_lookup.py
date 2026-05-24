import pytest

from app.tools.cve_lookup import CVELookupError, cve_to_finding, lookup_cve, normalize_cve_id


def test_normalize_cve_id() -> None:
    assert normalize_cve_id("cve-2024-12345") == "CVE-2024-12345"


def test_normalize_cve_id_rejects_invalid_format() -> None:
    with pytest.raises(CVELookupError):
        normalize_cve_id("2024-12345")


def test_lookup_cve_uses_offline_mock() -> None:
    cve = lookup_cve("CVE-2024-12345")

    assert cve.cve_id == "CVE-2024-12345"
    assert cve.severity == "high"
    assert cve.source == "offline-mock"


def test_lookup_cve_returns_offline_unavailable_for_unknown_cve() -> None:
    cve = lookup_cve("CVE-2099-99999")

    assert cve.cve_id == "CVE-2099-99999"
    assert cve.severity == "unknown"
    assert cve.source == "offline-unavailable"


def test_cve_to_finding_maps_cve_data() -> None:
    cve = lookup_cve("CVE-2024-12345")
    finding = cve_to_finding(cve)

    assert finding.id == "CVE-2024-12345"
    assert finding.severity == "high"
    assert finding.cve_ids == ["CVE-2024-12345"]


def test_cve_to_finding_marks_unavailable_details_as_inconclusive_input() -> None:
    cve = lookup_cve("CVE-2099-99999")
    finding = cve_to_finding(cve)

    assert finding.severity == "unknown"
    assert finding.confidence == "unknown"
    assert finding.cve_ids == []
    assert finding.evidence == ""
