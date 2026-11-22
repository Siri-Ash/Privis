"""Privacy, PII redaction and credential stripping pipeline."""

from __future__ import annotations
import re
from typing import List, Dict, Any


PATTERNS = [
    # Passwords / credentials
    (re.compile(r'(password|passwd|pwd|secret|auth_token|access_token|api_key)\s*[:=]\s*["\']?([^"\'\s]+)["\']?', re.IGNORECASE), r'\1=***REDACTED***'),
    # Bearer tokens
    (re.compile(r'Bearer\s+[A-Za-z0-9\-\._~\+\/]+=*', re.IGNORECASE), 'Bearer ***REDACTED_TOKEN***'),
    # Private keys
    (re.compile(r'-----BEGIN[ A-Z0-9_-]+KEY-----[\s\S]*?-----END[ A-Z0-9_-]+KEY-----'), '***REDACTED_PRIVATE_KEY***'),
    # Database connection strings with credentials
    (re.compile(r'(postgresql|mysql|mongodb|redis|amqp):\/\/[^:\s]+:([^@\s]+)@'), r'\1://***:***@'),
    # Credit card patterns
    (re.compile(r'\b(?:\d{4}[ -]?){3}\d{4}\b'), '***REDACTED_CC***'),
]


def redact_log_message(message: str) -> str:
    """Sanitizes sensitive information from raw log messages."""
    if not message:
        return ""
    sanitized = str(message)
    for pattern, replacement in PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def sanitize_log_entries(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sanitizes a batch of log records."""
    cleaned = []
    for entry in entries:
        raw_msg = entry.get("msg") or entry.get("message") or ""
        clean_msg = redact_log_message(raw_msg)
        cleaned.append({
            "timestamp": entry.get("timestamp"),
            "level": entry.get("level", "INFO"),
            "msg": clean_msg,
        })
    return cleaned
