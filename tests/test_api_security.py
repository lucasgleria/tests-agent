import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.services.api_security import (
    APIAuthError,
    FixedWindowRateLimiter,
    authenticate_api_token,
    configured_api_tokens,
    expected_api_token,
    is_authorized_token,
    token_from_authorization_header,
    write_api_log,
)


def test_is_authorized_token_uses_local_default(monkeypatch) -> None:
    monkeypatch.delenv("CYBERSEC_AGENT_API_TOKEN", raising=False)
    assert is_authorized_token("local-dev-token")
    assert not is_authorized_token("wrong")
    assert not is_authorized_token(None)


def test_expected_api_token_reads_environment(monkeypatch) -> None:
    monkeypatch.setenv("CYBERSEC_AGENT_API_TOKEN", "custom-test-token")

    assert expected_api_token() == "custom-test-token"
    assert is_authorized_token("custom-test-token")
    assert is_authorized_token(" custom-test-token ")


def test_configured_api_tokens_accept_json_roles_and_expiration(monkeypatch) -> None:
    expires_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    monkeypatch.setenv(
        "CYBERSEC_AGENT_API_TOKENS",
        json.dumps(
            [
                {"token": "viewer-token", "role": "viewer", "expires_at": expires_at},
                {"token": "analyst-token", "role": "analyst"},
            ]
        ),
    )

    records = configured_api_tokens()
    principal = authenticate_api_token("viewer-token", required_role="viewer")

    assert [record.role for record in records] == ["viewer", "analyst"]
    assert principal.role == "viewer"
    assert principal.is_expiring
    assert is_authorized_token("analyst-token", required_role="analyst")


def test_configured_api_tokens_accept_delimited_entries(monkeypatch) -> None:
    expires_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    monkeypatch.setenv("CYBERSEC_AGENT_API_TOKENS", f"viewer-token:viewer:{expires_at};admin-token:admin")

    assert authenticate_api_token("viewer-token").role == "viewer"
    assert authenticate_api_token("admin-token", required_role="admin").role == "admin"


def test_authenticate_api_token_rejects_expired_and_underprivileged_tokens(monkeypatch) -> None:
    expired_at = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    monkeypatch.setenv(
        "CYBERSEC_AGENT_API_TOKENS",
        json.dumps(
            [
                {"token": "expired-token", "role": "admin", "expires_at": expired_at},
                {"token": "viewer-token", "role": "viewer"},
            ]
        ),
    )

    try:
        authenticate_api_token("expired-token")
    except APIAuthError as exc:
        assert "expired" in str(exc)
    else:
        raise AssertionError("Expected APIAuthError")

    try:
        authenticate_api_token("viewer-token", required_role="analyst")
    except APIAuthError as exc:
        assert "cannot access" in str(exc)
    else:
        raise AssertionError("Expected APIAuthError")


def test_token_from_authorization_header() -> None:
    assert token_from_authorization_header("Bearer abc123") == "abc123"
    assert token_from_authorization_header("bearer 'abc123'") == "abc123"
    assert token_from_authorization_header("Basic abc123") is None


def test_fixed_window_rate_limiter_blocks_after_limit() -> None:
    limiter = FixedWindowRateLimiter(max_requests=2, window_seconds=60)
    now = datetime.now(UTC)

    assert limiter.allow("127.0.0.1", now=now)
    assert limiter.allow("127.0.0.1", now=now)
    assert not limiter.allow("127.0.0.1", now=now)


def test_write_api_log_redacts_detail() -> None:
    log_path = Path("data/logs/test_api_events.log")
    if log_path.exists():
        log_path.unlink()

    write_api_log("analyze_text", "test", "error", "token=abcdefghi", path=log_path)

    text = log_path.read_text(encoding="utf-8")
    assert "abcdefghi" not in text
    assert "token=[REDACTED]" in text

    log_path.unlink()
