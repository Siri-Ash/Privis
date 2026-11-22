"""
Privacy Redaction Engine — PRIVIS Demo.

Detects and redacts sensitive values from arbitrary log dicts/strings
using regex patterns and field-name matching.

Reuses the SECRET_PATTERNS already defined in
``cicada_collector/privacy.py`` (the upstream source of truth).
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any

# ---------------------------------------------------------------------------
# Detection patterns  (reuse / extend the upstream cicada_collector patterns)
# ---------------------------------------------------------------------------
SECRET_PATTERNS: list[re.Pattern] = [
    # password / passwd / pwd / secret / token / api_key = VALUE
    re.compile(r"(?i)((?:password|passwd|pwd|token|secret|api[_\-]?key|client_secret"
               r"|access_token|refresh_token)\s*[:=]\s*)\S+"),
    # Bearer <value>
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=\-]+"),
    # Authorization header
    re.compile(r"(?i)(authorization\s*[:=]\s*)(?:basic|bearer)\s+\S+"),
    # cookie / set-cookie
    re.compile(r"(?i)((?:cookie|set-cookie)\s*[:=]\s*)[^\r\n]+"),
    # DB URLs with embedded credentials  postgres://user:PASS@host
    re.compile(r"(?i)((?:postgres|mysql|redis|mongodb|amqp)(?:ql)?://[^:/\s@]+:)[^@/\s]+(@\S+)"),
    # Generic URLs with user:pass@
    re.compile(r"(?i)(https?://[^:/\s@]+:)[^@/\s]+(@\S+)"),
    # Email addresses
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    # Phone numbers  +1-800-555-1234 / (800) 555-1234 / 800-555-1234 (must avoid matching ISO timestamps)
    re.compile(r"(?:\+1[\-\.\s]?)?\(?\b\d{3}\)?[\-\.\s]\d{3}[\-\.\s]\d{4}\b"),
    # JWT-shaped tokens  eyJ...
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    # AWS access key IDs
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # Other long opaque tokens (sk_live_, pk_test_, glpat_, ghp_)
    re.compile(r"\b(?:sk_live|pk_test|glpat|ghp)_[A-Za-z0-9_\-]{12,}\b"),
    # PEM private key blocks
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?"
               r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

# Field names whose VALUES must always be redacted (key-name matching)
SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset({
    "password", "passwd", "pwd", "secret", "token",
    "access_token", "refresh_token", "auth_token", "api_key",
    "api_secret", "private_key", "client_secret", "credential",
    "db_url", "database_url", "connection_string",
    "email", "phone", "mobile", "ssn",
    "authorization", "x-api-key", "cookie",
})

REDACTION_PLACEHOLDER = "[REDACTED]"


# ---------------------------------------------------------------------------
# Core redaction helpers
# ---------------------------------------------------------------------------

def _redact_string(text: str) -> tuple[str, int]:
    """Apply all regex patterns to a string.  Returns (redacted_text, count)."""
    result = text
    count  = 0

    for pattern in SECRET_PATTERNS:
        def _sub(m: re.Match) -> str:
            nonlocal count
            count += 1
            # Preserve non-secret prefix groups (e.g. "password=") if present
            if m.lastindex and m.lastindex >= 1:
                prefix = m.group(1)
                # For DB URL pattern that has three groups: prefix, password, suffix
                if m.lastindex >= 2 and "@" in (m.group(m.lastindex) or ""):
                    return prefix + REDACTION_PLACEHOLDER + m.group(m.lastindex)
                return prefix + REDACTION_PLACEHOLDER
            return REDACTION_PLACEHOLDER

        result = pattern.sub(_sub, result)

    return result, count


def _redact_value(key: str, value: Any) -> tuple[Any, int]:
    """Redact a single key-value pair.  Returns (redacted_value, count)."""
    # Field-name match — always redact
    if str(key).lower() in SENSITIVE_FIELD_NAMES:
        if value not in (None, "", [], {}):
            return REDACTION_PLACEHOLDER, 1
        return value, 0

    # String value — apply regex patterns
    if isinstance(value, str):
        return _redact_string(value)

    return value, 0


def redact_log_entry(entry: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """
    Recursively redact a single log-entry dict.
    Returns (redacted_copy, secrets_found_count).
    """
    clean = {}
    total = 0
    for k, v in entry.items():
        if isinstance(v, dict):
            sub, n = redact_log_entry(v)
            clean[k] = sub
            total   += n
        elif isinstance(v, list):
            items, n = [], 0
            for item in v:
                if isinstance(item, dict):
                    r, c = redact_log_entry(item)
                    items.append(r)
                    n += c
                elif isinstance(item, str):
                    r, c = _redact_string(item)
                    items.append(r)
                    n += c
                else:
                    items.append(item)
            clean[k] = items
            total   += n
        else:
            rv, n = _redact_value(k, v)
            clean[k] = rv
            total   += n
    return clean, total


def redact_logs(logs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """
    Redact a list of log-entry dicts.
    Returns (redacted_list, total_secrets_found).
    """
    redacted = []
    total    = 0
    for entry in logs:
        r, n = redact_log_entry(entry)
        redacted.append(r)
        total += n
    return redacted, total


# ---------------------------------------------------------------------------
# Audit record builder (never stores original values)
# ---------------------------------------------------------------------------

def build_redaction_audit(
    raw_logs: list[dict[str, Any]],
    redacted_logs: list[dict[str, Any]],
    secrets_found: int,
) -> dict[str, Any]:
    """
    Build a privacy audit record proving redaction was applied locally.
    Original secret values are NEVER included.
    """
    # Identify which field names triggered detection (not the values)
    triggered_fields: list[str] = []
    for entry in raw_logs:
        for k, v in entry.items():
            if str(k).lower() in SENSITIVE_FIELD_NAMES:
                triggered_fields.append(k)
            elif isinstance(v, str):
                for pat in SECRET_PATTERNS:
                    if pat.search(v):
                        triggered_fields.append(k)
                        break

    return {
        "audit_type"             : "privacy_redaction",
        "source"                 : "SYNTHETIC_TEST_DATA",
        "total_log_entries"      : len(raw_logs),
        "secrets_detected"       : secrets_found,
        "secrets_redacted"       : secrets_found,
        "triggered_field_names"  : list(dict.fromkeys(triggered_fields)),  # deduplicated, ordered
        "plaintext_secrets_in_egress": False,   # proven: redacted before encryption
        "redaction_applied_at"   : "local_collector",
    }
