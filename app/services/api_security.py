from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.agents.guardrails import redact_secrets
from app.services.env_loader import load_project_env

DEFAULT_API_TOKEN = "local-dev-token"
DEFAULT_API_LOG = Path("data/logs/api_events.log")
VALID_API_ROLES = {"viewer", "analyst", "admin"}
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}
load_project_env()


class APIAuthError(ValueError):
    """Raised when an API token is missing, invalid, expired, or underprivileged."""


@dataclass(frozen=True, slots=True)
class APIPrincipal:
    token_id: str
    role: str
    expires_at: datetime | None = None

    @property
    def is_expiring(self) -> bool:
        return self.expires_at is not None


@dataclass(frozen=True, slots=True)
class APITokenRecord:
    token: str
    role: str = "admin"
    expires_at: datetime | None = None


def expected_api_token() -> str:
    return _clean_token(os.getenv("CYBERSEC_AGENT_API_TOKEN", DEFAULT_API_TOKEN))


def is_authorized_token(token: str | None, required_role: str = "viewer") -> bool:
    try:
        authenticate_api_token(token, required_role=required_role)
    except APIAuthError:
        return False
    return True


def authenticate_api_token(
    token: str | None,
    required_role: str = "viewer",
    now: datetime | None = None,
) -> APIPrincipal:
    cleaned = _clean_token(token)
    if not cleaned:
        raise APIAuthError("Invalid or missing API token.")
    if required_role not in VALID_API_ROLES:
        raise APIAuthError(f"Required API role must be one of: {', '.join(sorted(VALID_API_ROLES))}.")

    current = now or datetime.now(UTC)
    for record in configured_api_tokens():
        if cleaned != record.token:
            continue
        if record.expires_at is not None and record.expires_at <= current:
            raise APIAuthError("API token has expired.")
        if ROLE_RANK[record.role] < ROLE_RANK[required_role]:
            raise APIAuthError(f"API token role '{record.role}' cannot access '{required_role}' endpoints.")
        return APIPrincipal(token_id=_token_id(cleaned), role=record.role, expires_at=record.expires_at)
    raise APIAuthError("Invalid or missing API token.")


def configured_api_tokens() -> list[APITokenRecord]:
    configured = os.getenv("CYBERSEC_AGENT_API_TOKENS", "").strip()
    if configured:
        return _parse_configured_tokens(configured)
    return [APITokenRecord(token=expected_api_token(), role="admin")]


def token_from_authorization_header(value: str | None) -> str | None:
    if not value:
        return None
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return _clean_token(token)


def _clean_token(value: str | None) -> str:
    return (value or "").strip().strip("'\"")


def _parse_configured_tokens(value: str) -> list[APITokenRecord]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return _parse_delimited_tokens(value)

    if isinstance(parsed, dict):
        parsed = parsed.get("tokens")
    if not isinstance(parsed, list):
        raise APIAuthError("CYBERSEC_AGENT_API_TOKENS must be a JSON list or semicolon-delimited token list.")

    records = [_token_record_from_mapping(item) for item in parsed]
    if not records:
        raise APIAuthError("CYBERSEC_AGENT_API_TOKENS must define at least one token.")
    return records


def _parse_delimited_tokens(value: str) -> list[APITokenRecord]:
    records: list[APITokenRecord] = []
    for item in value.split(";"):
        raw = item.strip()
        if not raw:
            continue
        token, _, rest = raw.partition(":")
        role, _, expires_at = rest.partition(":")
        records.append(
            APITokenRecord(
                token=_require_token(token),
                role=_normalize_role(role or "admin"),
                expires_at=_parse_expires_at(expires_at or None),
            )
        )
    if not records:
        raise APIAuthError("CYBERSEC_AGENT_API_TOKENS must define at least one token.")
    return records


def _token_record_from_mapping(value: Any) -> APITokenRecord:
    if not isinstance(value, dict):
        raise APIAuthError("Each JSON API token entry must be an object.")
    return APITokenRecord(
        token=_require_token(value.get("token")),
        role=_normalize_role(str(value.get("role") or "admin")),
        expires_at=_parse_expires_at(value.get("expires_at")),
    )


def _require_token(value: Any) -> str:
    token = _clean_token(str(value or ""))
    if not token:
        raise APIAuthError("API token entries must include a token.")
    return token


def _normalize_role(value: str) -> str:
    role = value.strip().lower() or "admin"
    if role not in VALID_API_ROLES:
        raise APIAuthError(f"API token role must be one of: {', '.join(sorted(VALID_API_ROLES))}.")
    return role


def _parse_expires_at(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise APIAuthError("API token expires_at must be an ISO-8601 datetime.") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _token_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


@dataclass(slots=True)
class FixedWindowRateLimiter:
    max_requests: int = 60
    window_seconds: int = 60
    _requests: dict[str, list[datetime]] = field(default_factory=dict)

    def allow(self, client_id: str, now: datetime | None = None) -> bool:
        current = now or datetime.now(UTC)
        window_start = current - timedelta(seconds=self.window_seconds)
        recent = [timestamp for timestamp in self._requests.get(client_id, []) if timestamp >= window_start]
        if len(recent) >= self.max_requests:
            self._requests[client_id] = recent
            return False
        recent.append(current)
        self._requests[client_id] = recent
        return True


def write_api_log(
    event: str,
    client_id: str,
    status: str,
    detail: str = "",
    path: Path | str = DEFAULT_API_LOG,
) -> Path:
    log_path = Path(path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = (
        f"{datetime.now(UTC).isoformat()} "
        f"event={redact_secrets(event)} "
        f"client={redact_secrets(client_id)} "
        f"status={redact_secrets(status)} "
        f"detail={redact_secrets(detail)}\n"
    )
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(line)
    return log_path
