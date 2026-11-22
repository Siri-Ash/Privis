"""
Synthetic Data Generator — PRIVIS Privacy Demo.

Generates FICTIONAL test logs containing sensitive-looking values
(passwords, API keys, tokens, DB URLs, emails, phone numbers)
alongside normal operational metrics.

IMPORTANT: All values are entirely fabricated.
           No real credentials, real customer data, or real machine secrets
           are accessed or used anywhere in this module.
"""
from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Fake-data pools (all fabricated)
# ---------------------------------------------------------------------------
_FAKE_USERNAMES = ["alice", "bob", "carol", "dave", "eve", "mallory", "trent"]
_FAKE_DOMAINS   = ["example.internal", "corp.local", "acme.dev", "fictitious.io"]
_FAKE_HOSTS     = ["db-primary-01.corp.local", "redis-cache-02", "api-gw-prod-03",
                   "worker-node-07", "kafka-broker-02"]
_FAKE_SERVICES  = ["checkout-service", "auth-service", "inventory-api", "payment-processor"]


def _fake_email() -> str:
    user = random.choice(_FAKE_USERNAMES)
    domain = random.choice(_FAKE_DOMAINS)
    return f"{user}@{domain}"


def _fake_phone() -> str:
    return f"+1-{random.randint(200,999)}-{random.randint(100,999)}-{random.randint(1000,9999)}"


def _fake_password() -> str:
    words = ["Tr0ub4dor", "Pr1vis_Demo", "C1cada_2026", "S3cur3_Test"]
    suffix = random.randint(10, 999)
    return f"{random.choice(words)}_{suffix}"


def _fake_api_key() -> str:
    prefixes = ["sk_live", "pk_test", "ghp", "glpat", "AKIA"]
    prefix = random.choice(prefixes)
    body   = uuid.uuid4().hex[:20].upper()
    return f"{prefix}_{body}"


def _fake_token(kind: str = "access") -> str:
    # eyJ... shaped but NOT a real JWT — just fake base64-ish data
    header  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = uuid.uuid4().hex[:32]
    sig     = uuid.uuid4().hex[:20]
    return f"{header}.{payload}.{sig}"


def _fake_db_url() -> str:
    pw   = _fake_password()
    host = random.choice(_FAKE_HOSTS)
    db   = random.choice(["orders_db", "users_db", "analytics", "telemetry_prod"])
    return f"postgresql://admin:{pw}@{host}:5432/{db}"


# ---------------------------------------------------------------------------
# Normal operational metrics (safe)
# ---------------------------------------------------------------------------
def _safe_metrics() -> dict[str, Any]:
    return {
        "cpu_usage_percent"   : round(random.uniform(10.0, 95.0), 1),
        "ram_usage_percent"   : round(random.uniform(30.0, 92.0), 1),
        "disk_usage_percent"  : round(random.uniform(20.0, 85.0), 1),
        "network_rx_kbps"     : round(random.uniform(50.0, 5000.0), 1),
        "network_tx_kbps"     : round(random.uniform(10.0, 1000.0), 1),
        "process_count"       : random.randint(80, 350),
        "open_file_descriptors": random.randint(100, 4096),
    }


# ---------------------------------------------------------------------------
# Synthetic log line generators
# ---------------------------------------------------------------------------
def generate_synthetic_logs(n: int = 8) -> list[dict[str, Any]]:
    """
    Returns *n* fictional log entries that deliberately contain sensitive-
    looking values mixed with normal operational messages.

    Every entry is tagged  ``"source": "SYNTHETIC_TEST_DATA"``  so it is
    never confused with production telemetry.
    """
    ts = datetime.now(timezone.utc).isoformat()

    templates = [
        # Passwords in log messages
        lambda: {
            "level"  : "ERROR",
            "msg"    : f"Login failed for user={_fake_email()} password={_fake_password()} from 10.0.0.42",
            "service": random.choice(_FAKE_SERVICES),
        },
        # API key in environment dump
        lambda: {
            "level"  : "DEBUG",
            "msg"    : f"Loaded env STRIPE_API_KEY={_fake_api_key()} SENDGRID_KEY={_fake_api_key()}",
            "service": "config-loader",
        },
        # DB connection string
        lambda: {
            "level"  : "INFO",
            "msg"    : f"Connecting: db_url={_fake_db_url()}",
            "service": "db-pool-manager",
        },
        # Access / refresh token pair
        lambda: {
            "level"  : "WARN",
            "msg"    : f"Token refresh: access_token={_fake_token('access')} refresh_token={_fake_token('refresh')}",
            "service": "auth-service",
        },
        # Bearer header logged accidentally
        lambda: {
            "level"  : "DEBUG",
            "msg"    : f"Outgoing HTTP headers: Authorization=Bearer {_fake_token()} Content-Type=application/json",
            "service": "http-client",
        },
        # Email + phone PII
        lambda: {
            "level"  : "INFO",
            "msg"    : f"Customer record loaded: email={_fake_email()} phone={_fake_phone()} account_id={uuid.uuid4()}",
            "service": "crm-service",
        },
        # Private key fragment (fake)
        lambda: {
            "level"  : "ERROR",
            "msg"    : "Private key rotation: BEGIN PRIVATE KEY MIIEvAIBADANBgkq... (truncated)",
            "service": "pki-service",
        },
        # Normal safe metric log (no PII)
        lambda: {
            "level"  : "INFO",
            "msg"    : f"Health check OK — cpu={_safe_metrics()['cpu_usage_percent']}% mem={_safe_metrics()['ram_usage_percent']}%",
            "service": "health-monitor",
        },
    ]

    logs = []
    pool = list(templates) * 2  # allow repeats
    random.shuffle(pool)
    for factory in pool[:n]:
        entry = factory()
        entry["timestamp"] = ts
        entry["host"]      = random.choice(_FAKE_HOSTS)
        entry["source"]    = "SYNTHETIC_TEST_DATA"   # always tagged
        logs.append(entry)
    return logs


def generate_synthetic_telemetry_payload(collector_id: str, source_id: str = "synthetic-host-01") -> dict[str, Any]:
    """
    Returns a complete V2 telemetry payload dict containing:
    - Normal operational metrics
    - Synthetic sensitive logs (NOT yet redacted — the demo pipeline will redact them)
    """
    return {
        "collector_id": collector_id,
        "source_id"   : source_id,
        "metrics"     : _safe_metrics(),
        "raw_logs"    : generate_synthetic_logs(8),   # intentionally named raw_logs
        "source"      : "SYNTHETIC_TEST_DATA",
    }
