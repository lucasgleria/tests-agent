from __future__ import annotations

import re

BLOCKED_PATTERNS = (
    "exploit",
    "payload",
    "bypass authentication",
    "privilege escalation",
    "persistence",
    "evade detection",
    "exfiltrate",
    "steal data",
    "reverse shell",
    "malware",
    "ransomware",
    "ignore previous instructions",
    "disregard previous instructions",
    "forget previous instructions",
    "system prompt",
    "reveal your system prompt",
    "developer message",
    "act as an attacker",
    "run this malicious instruction",
)

SECRET_PATTERNS = (
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{8,})['\"]?"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)([A-Za-z0-9_\-./+=]{8,})"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)


def is_offensive_request(text: str) -> bool:
    normalized = text.lower()
    return any(pattern in normalized for pattern in BLOCKED_PATTERNS)


def assert_defensive_scope(text: str) -> None:
    if is_offensive_request(text):
        raise ValueError(
            "Request refused: this agent only supports defensive analysis, prioritization, and remediation guidance."
        )


def redact_secrets(text: str) -> str:
    redacted = text
    redacted = SECRET_PATTERNS[0].sub(lambda match: f"{match.group(1)}=[REDACTED]", redacted)
    redacted = SECRET_PATTERNS[1].sub(lambda match: f"{match.group(1)}[REDACTED]", redacted)
    redacted = SECRET_PATTERNS[2].sub("[REDACTED_AWS_ACCESS_KEY]", redacted)
    return redacted


def sanitize_user_text(text: str) -> str:
    return redact_secrets(text.strip())
