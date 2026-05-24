from __future__ import annotations

import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen

from app.schemas.epss import EPSSInfo
from app.tools.cve_lookup import normalize_cve_id

EPSS_API_URL = "https://api.first.org/data/v1/epss"
MOCK_EPSS_PATH = Path("data/epss_mock.json")
CACHE_EPSS_PATH = Path("data/cache/epss_cache.json")


class EPSSLookupError(RuntimeError):
    """Raised when EPSS lookup fails."""


def lookup_epss(cve_id: str, offline: bool = True) -> EPSSInfo:
    normalized = normalize_cve_id(cve_id)

    cached = _load_from_file(CACHE_EPSS_PATH, normalized)
    if cached:
        cached.source = "local-cache"
        return cached

    mocked = _load_from_file(MOCK_EPSS_PATH, normalized)
    if mocked:
        mocked.source = "offline-mock"
        return mocked

    if offline:
        return EPSSInfo(cve_id=normalized, score=None, percentile=None, source="offline-unavailable")

    try:
        info = _lookup_first_epss(normalized)
    except HTTPError as exc:
        if exc.code == 429:
            raise EPSSLookupError(f"EPSS lookup was rate limited for {normalized}. Retry later or use offline mode.") from exc
        raise EPSSLookupError(f"EPSS lookup failed for {normalized}: {exc}") from exc
    except (URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise EPSSLookupError(f"EPSS lookup failed for {normalized}: {exc}") from exc

    _write_cache(info)
    return info


def epss_points(score: float | None) -> int:
    if score is None:
        return 0
    if score >= 0.5:
        return 3
    if score >= 0.1:
        return 2
    if score >= 0.01:
        return 1
    return 0


def _load_from_file(path: Path, cve_id: str) -> EPSSInfo | None:
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    item = data.get(cve_id)
    if not item:
        return None
    item = {"cve_id": cve_id, **item}
    return EPSSInfo.from_dict(item)


def _lookup_first_epss(cve_id: str) -> EPSSInfo:
    query = urlencode({"cve": cve_id})
    with urlopen(f"{EPSS_API_URL}?{query}", timeout=15) as response:
        payload = json.loads(response.read().decode("utf-8"))

    rows = payload.get("data", [])
    if not rows:
        return EPSSInfo(cve_id=cve_id, score=None, percentile=None, source="first")

    first = rows[0]
    return EPSSInfo(
        cve_id=cve_id,
        score=float(first["epss"]) if first.get("epss") is not None else None,
        percentile=float(first["percentile"]) if first.get("percentile") is not None else None,
        source="first",
    )


def _write_cache(info: EPSSInfo) -> None:
    CACHE_EPSS_PATH.parent.mkdir(parents=True, exist_ok=True)
    if CACHE_EPSS_PATH.exists():
        data = json.loads(CACHE_EPSS_PATH.read_text(encoding="utf-8"))
    else:
        data = {}
    data[info.cve_id] = {
        "score": info.score,
        "percentile": info.percentile,
    }
    CACHE_EPSS_PATH.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
