from __future__ import annotations

import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen

from app.schemas.cve import CVEInfo

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MOCK_CVE_PATH = Path("data/cve_mock.json")
CACHE_CVE_PATH = Path("data/cache/cve_cache.json")


class CVELookupError(RuntimeError):
    """Raised when a CVE cannot be found in any configured source."""


def lookup_cve(cve_id: str, offline: bool = True) -> CVEInfo:
    normalized = normalize_cve_id(cve_id)

    cached = _load_from_file(CACHE_CVE_PATH, normalized)
    if cached:
        cached.source = "local-cache"
        return cached

    mocked = _load_from_file(MOCK_CVE_PATH, normalized)
    if mocked:
        mocked.source = "offline-mock"
        return mocked

    if offline:
        return CVEInfo(
            cve_id=normalized,
            description="No local CVE details were available. Run with live lookup enabled when network access is available.",
            severity="unknown",
            source="offline-unavailable",
            references=[f"https://nvd.nist.gov/vuln/detail/{normalized}"],
        )

    try:
        info = _lookup_nvd(normalized)
    except HTTPError as exc:
        if exc.code == 429:
            raise CVELookupError(f"NVD lookup was rate limited for {normalized}. Retry later or use offline mode.") from exc
        raise CVELookupError(f"NVD lookup failed for {normalized}: {exc}") from exc
    except (URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise CVELookupError(f"NVD lookup failed for {normalized}: {exc}") from exc

    _write_cache(info)
    return info


def normalize_cve_id(cve_id: str) -> str:
    normalized = cve_id.strip().upper()
    if not normalized.startswith("CVE-"):
        raise CVELookupError("CVE ID must start with 'CVE-'.")
    parts = normalized.split("-")
    if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
        raise CVELookupError("CVE ID must use the format CVE-YYYY-NNNN.")
    return normalized


def cve_to_finding(cve: CVEInfo):
    from app.schemas.finding import Finding

    severity = cve.severity if cve.severity in {"low", "medium", "high", "critical"} else "unknown"
    has_verified_details = cve.source != "offline-unavailable"
    return Finding.from_dict(
        {
            "id": cve.cve_id,
            "title": f"{cve.cve_id} vulnerability review",
            "description": cve.description,
            "source": cve.source,
            "affected_asset": "unknown",
            "asset_exposure": "unknown",
            "severity": severity,
            "confidence": "medium" if has_verified_details else "unknown",
            "cve_ids": [cve.cve_id] if has_verified_details else [],
            "evidence": cve.description if has_verified_details else "",
            "business_criticality": "unknown",
            "data_sensitivity": "unknown",
            "epss_score": None,
        }
    )


def _load_from_file(path: Path, cve_id: str) -> CVEInfo | None:
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    item = data.get(cve_id)
    if not item:
        return None
    item = {"cve_id": cve_id, **item}
    return CVEInfo.from_dict(item)


def _lookup_nvd(cve_id: str) -> CVEInfo:
    query = urlencode({"cveId": cve_id})
    with urlopen(f"{NVD_API_URL}?{query}", timeout=15) as response:
        payload = json.loads(response.read().decode("utf-8"))

    vulnerabilities = payload.get("vulnerabilities", [])
    if not vulnerabilities:
        raise CVELookupError(f"CVE not found in NVD: {cve_id}")

    cve_data = vulnerabilities[0]["cve"]
    descriptions = cve_data.get("descriptions", [])
    description = next(
        (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
        descriptions[0].get("value", "No description available.") if descriptions else "No description available.",
    )
    severity, cvss_score = _extract_cvss(cve_data.get("metrics", {}))
    references = [item.get("url", "") for item in cve_data.get("references", {}).get("referenceData", [])]
    references = [reference for reference in references if reference]

    return CVEInfo(
        cve_id=cve_id,
        description=description,
        severity=severity,
        cvss_score=cvss_score,
        source="nvd",
        references=references or [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
    )


def _extract_cvss(metrics: dict) -> tuple[str, float | None]:
    metric_groups = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
    for group in metric_groups:
        values = metrics.get(group)
        if not values:
            continue
        first = values[0]
        cvss_data = first.get("cvssData", {})
        severity = first.get("baseSeverity") or cvss_data.get("baseSeverity") or "unknown"
        score = cvss_data.get("baseScore")
        return str(severity).lower(), float(score) if score is not None else None
    return "unknown", None


def _write_cache(info: CVEInfo) -> None:
    CACHE_CVE_PATH.parent.mkdir(parents=True, exist_ok=True)
    if CACHE_CVE_PATH.exists():
        data = json.loads(CACHE_CVE_PATH.read_text(encoding="utf-8"))
    else:
        data = {}
    data[info.cve_id] = {
        "description": info.description,
        "severity": info.severity,
        "cvss_score": info.cvss_score,
        "references": info.references,
    }
    CACHE_CVE_PATH.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
