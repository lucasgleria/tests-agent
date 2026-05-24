from app.tools.epss_lookup import epss_points, lookup_epss


def test_lookup_epss_uses_offline_mock() -> None:
    epss = lookup_epss("CVE-2024-12345")

    assert epss.cve_id == "CVE-2024-12345"
    assert epss.score == 0.42
    assert epss.percentile == 0.91
    assert epss.source == "offline-mock"


def test_lookup_epss_returns_unavailable_for_unknown_cve() -> None:
    epss = lookup_epss("CVE-2099-99999")

    assert epss.score is None
    assert epss.percentile is None
    assert epss.source == "offline-unavailable"


def test_epss_points_are_bounded_and_small() -> None:
    assert epss_points(None) == 0
    assert epss_points(0.001) == 0
    assert epss_points(0.02) == 1
    assert epss_points(0.2) == 2
    assert epss_points(0.8) == 3
