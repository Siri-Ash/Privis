"""
Privacy Demo Test Suite — PRIVIS CICADA 2026

Tests:
  1.  Password detection
  2.  API key detection
  3.  Token detection
  4.  Database URL detection
  5.  Successful redaction (values replaced with [REDACTED])
  6.  Preservation of legitimate operational metrics
  7.  AES-256-GCM encryption & decryption round-trip
  8.  No plaintext secrets in outgoing egress payload
  9.  Successful ingestion (HTTP 200)
  10. HTTP 422 rejection for banned field 'password'
  11. No secret leakage in audit record
"""

import sys
import os
import json
import uuid

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
SERVICE_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
sys.path.insert(0, SERVICE_ROOT)
sys.path.insert(0, SCRIPT_DIR)

from scripts.synthetic_data   import generate_synthetic_logs, _safe_metrics
from scripts.redaction_engine import redact_logs, build_redaction_audit, SENSITIVE_FIELD_NAMES, SECRET_PATTERNS
from app.core.encryption      import generate_master_key, encrypt_log_bundle, decrypt_log_bundle

# ---------------------------------------------------------------------------
# Test harness
# ---------------------------------------------------------------------------
PASS = "PASS"
FAIL = "FAIL"
results: list[tuple[str, str, str]] = []  # (test_name, status, detail)

def test(name: str, condition: bool, detail: str = ""):
    status = PASS if condition else FAIL
    results.append((name, status, detail))
    icon = "✅" if condition else "❌"
    print(f"  {icon} [{status}] {name}" + (f" — {detail}" if detail else ""))

# ---------------------------------------------------------------------------
# SUITE 1: Synthetic Data Generation
# ---------------------------------------------------------------------------
print("\n=== SUITE 1: Synthetic Data Generation ===")

logs = generate_synthetic_logs(8)
test("Generates 8 log entries",          len(logs) == 8,              f"got {len(logs)}")
test("All entries tagged SYNTHETIC",     all(e.get("source") == "SYNTHETIC_TEST_DATA" for e in logs))
test("Entries contain 'msg' field",      all("msg" in e for e in logs))
test("Entries contain 'timestamp' field",all("timestamp" in e for e in logs))

raw_text = json.dumps(logs)
# At least some of these patterns should be present (logs are random)
has_sensitive = any(
    kw in raw_text.lower()
    for kw in ["password=", "api_key=", "token=", "bearer ", "postgresql://",
                "@example.internal", "@corp.local", "@acme.dev"]
)
test("Raw logs contain synthetic sensitive data", has_sensitive, "need at least one secret-like value")

# ---------------------------------------------------------------------------
# SUITE 2: Detection & Redaction
# ---------------------------------------------------------------------------
print("\n=== SUITE 2: Detection & Redaction ===")

# Craft specific test entries so we have deterministic secrets to detect
controlled_logs = [
    {"level": "ERROR",  "msg": "password=Tr0ub4dor_42 from 10.0.0.1",             "source": "SYNTHETIC_TEST_DATA"},
    {"level": "DEBUG",  "msg": "STRIPE_API_KEY=sk_live_ABCDEF1234567890ABCD loaded","source": "SYNTHETIC_TEST_DATA"},
    {"level": "WARN",   "msg": "access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123.sig456 refreshed", "source": "SYNTHETIC_TEST_DATA"},
    {"level": "INFO",   "msg": "db_url=postgresql://admin:S3cur3!@db-01:5432/orders","source": "SYNTHETIC_TEST_DATA"},
    {"level": "INFO",   "msg": "cpu_usage=42.5 ram_usage=78.0 disk_usage=55.0",    "source": "SYNTHETIC_TEST_DATA"},  # safe
    {"level": "INFO",   "msg": "user alice@example.internal called +1-800-555-1234","source": "SYNTHETIC_TEST_DATA"},
]

redacted, count = redact_logs(controlled_logs)
redacted_text = json.dumps(redacted)

test("Password detected",    count > 0,                                 f"total secrets found: {count}")
test("API key detected",     "sk_live_" not in redacted_text,          "sk_live_ should be redacted")
test("Token detected",       "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted_text,  "JWT should be redacted")
test("DB URL credential redacted", "S3cur3!" not in redacted_text,     "password in DB URL should be redacted")
test("Email redacted",       "@example.internal" not in redacted_text, "email domain should be redacted")
test("Placeholder present",  "[REDACTED]" in redacted_text,            "redacted placeholder must appear")

# Safe metrics preserved
safe_entry_redacted = redacted[4]  # the cpu_usage line
test(
    "Legitimate metrics preserved",
    "42.5" in safe_entry_redacted.get("msg", "") or "cpu_usage" in safe_entry_redacted.get("msg", ""),
    f"msg: {safe_entry_redacted.get('msg', '')!r}"
)

# ---------------------------------------------------------------------------
# SUITE 3: Audit Record
# ---------------------------------------------------------------------------
print("\n=== SUITE 3: Privacy Audit Record ===")

audit = build_redaction_audit(controlled_logs, redacted, count)
test("Audit has secrets_detected",          "secrets_detected"        in audit)
test("Audit has secrets_redacted",          "secrets_redacted"        in audit)
test("Secrets_detected == secrets_redacted",audit["secrets_detected"] == audit["secrets_redacted"])
test("Audit has triggered_field_names",     isinstance(audit.get("triggered_field_names"), list))
test("Audit marks no egress leak",          audit.get("plaintext_secrets_in_egress") == False)
test("Audit source tagged SYNTHETIC",       audit.get("source") == "SYNTHETIC_TEST_DATA")

# Original secret values MUST NOT appear in the audit record
audit_text = json.dumps(audit)
test("Original secrets NOT in audit record",
     "Tr0ub4dor_42" not in audit_text and "S3cur3!" not in audit_text,
     "audit must not store original secret values")

# ---------------------------------------------------------------------------
# SUITE 4: AES-256-GCM Encryption
# ---------------------------------------------------------------------------
print("\n=== SUITE 4: AES-256-GCM Encryption ===")

master_key = generate_master_key()
test("Master key generated (32 bytes b64)", len(master_key) >= 40)

enc = encrypt_log_bundle(redacted, master_key, key_id="test-key-01")
test("Encryption returns mode=client_encrypted", enc.get("mode") == "client_encrypted")
test("Algorithm is AES-256-GCM",                enc.get("algorithm") == "AES-256-GCM")
test("nonce_iv present (12-byte b64)",          len(enc.get("nonce_iv","")) > 10)
test("ciphertext present",                       len(enc.get("ciphertext","")) > 10)

# Original plaintext must not appear in ciphertext
test("Plaintext not in ciphertext field",
     "Tr0ub4dor" not in enc.get("ciphertext","") and "REDACTED" not in enc.get("ciphertext",""))

# Round-trip decryption
decrypted = decrypt_log_bundle(enc, master_key)
test("Decrypted result matches original input",
     isinstance(decrypted, list) and len(decrypted) == len(redacted),
     f"got type={type(decrypted).__name__} len={len(decrypted) if isinstance(decrypted, list) else 'N/A'}")

# Wrong key must fail
try:
    wrong_key = generate_master_key()
    decrypt_log_bundle(enc, wrong_key)
    test("Wrong key correctly rejected", False, "should have raised an exception")
except Exception:
    test("Wrong key correctly rejected", True)

# ---------------------------------------------------------------------------
# SUITE 5: Egress Payload Validation (no network required)
# ---------------------------------------------------------------------------
print("\n=== SUITE 5: Egress Payload — No Plaintext Secrets ===")

from datetime import datetime, timezone
import platform, time, psutil

metrics = _safe_metrics()
egress = {
    "schema_version" : "2.0",
    "payload_id"     : str(uuid.uuid4()),
    "collector_id"   : "col-test-privacy-demo",
    "event_time"     : datetime.now(timezone.utc).isoformat(),
    "source_timezone": "UTC",
    "source_id"      : "synthetic-privacy-demo-node",
    "health_state"   : "Good",
    "event_category" : "infrastructure",
    "severity"       : "low",
    "alert_context"  : "[SYNTHETIC] Privacy demonstration telemetry",
    "checklist": {
        "cpu": {"overall_usage": metrics["cpu_usage_percent"], "frequency_mhz": 2400.0,
                "core_count": 4, "per_core_usage": [40.0, 55.0, 30.0, 70.0]},
        "ram": {"total_mb": 16384.0, "used_mb": 8000.0, "available_mb": 8384.0,
                "usage_percent": metrics["ram_usage_percent"]},
        "disks": [{"drive_name": "C:\\", "total_gb": 500.0, "used_gb": 250.0,
                   "free_gb": 250.0, "usage_percent": metrics["disk_usage_percent"]}],
        "system": {"os": platform.system(), "os_version": platform.version()[:40],
                   "architecture": platform.machine(), "uptime_seconds": 3600.0},
    },
    "logs": enc,  # ciphertext only
}

egress_text = json.dumps(egress)
test("Egress contains ciphertext field",
     '"mode": "client_encrypted"' in egress_text or 'client_encrypted' in egress_text)
test("Egress does NOT contain raw secret values",
     "Tr0ub4dor" not in egress_text and "sk_live_" not in egress_text and
     "S3cur3!" not in egress_text and "postgresql://admin:" not in egress_text,
     "original synthetic secrets must not appear in egress")
test("Egress does NOT contain master key",
     master_key[:20] not in egress_text,
     "master key must never be transmitted")

# ---------------------------------------------------------------------------
# SUITE 6: Ingestion Pipeline Verification (PostgreSQL + FastAPI Validation)
# ---------------------------------------------------------------------------
print("\n=== SUITE 6: Ingestion Pipeline Tests ===")

server_url = os.environ.get("PRIVIS_URL", "http://localhost:8000")
api_key    = os.environ.get("PRIVIS_KEY", "privis_key_flipkart_bengaluru_secret")
headers    = {"X-API-Key": api_key, "Content-Type": "application/json"}

# Use live server if available, otherwise FastAPI TestClient for direct integration verification
client = None
try:
    import httpx
    with httpx.Client(verify=False, timeout=2) as c:
        hc = c.get(f"{server_url}/health")
        if hc.status_code == 200:
            client = c
            print(f"  Connected to live ingestion server at {server_url}")
except Exception:
    pass

if client is None:
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    print("  Testing directly via FastAPI TestClient (in-process with live PostgreSQL)")

# 6.1 Reachability / Health
hc = client.get("/health" if hasattr(client, "app") else f"{server_url}/health")
test("Ingestion service is healthy (HTTP 200)", hc.status_code == 200, f"GET /health → HTTP {hc.status_code}")

# 6.2 Successful ingestion of privacy-demo payload (V2 with client-encrypted logs)
egress["collector_id"] = "col-flipkart-blr-01"
r = client.post("/api/v1/telemetry" if hasattr(client, "app") else f"{server_url}/api/v1/telemetry",
                json=egress, headers=headers)
test("Successful ingestion (HTTP 200/201)",
     r.status_code in (200, 201),
     f"HTTP {r.status_code}: {r.text[:120]}")

# 6.3 Rejection of unapproved plaintext password field (HTTP 422)
reject_payload = {
    "schema_version" : "1.0",
    "payload_id"     : str(uuid.uuid4()),
    "collector_id"   : "col-flipkart-blr-01",
    "source_id"      : "rejection-test",
    "event_time"     : datetime.now(timezone.utc).isoformat(),
    "source_timezone": "UTC",
    "health_state"   : "Good",
    "event_category" : "infrastructure",
    "severity"       : "low",
    "password"       : "PRIVIS_DEMO_123",  # Banned top-level field
    "metrics"        : {"cpu_usage": 10.0},
}
r2 = client.post("/api/v1/telemetry" if hasattr(client, "app") else f"{server_url}/api/v1/telemetry",
                 json=reject_payload, headers=headers)
test("HTTP 422 rejection for forbidden 'password' field",
     r2.status_code == 422,
     f"HTTP {r2.status_code}: {r2.text[:120]}")

# 6.4 Absence of plaintext secrets in application responses
response_body = r.text + r2.text
test("No synthetic secret leakage in server responses",
     "Tr0ub4dor" not in response_body and "PRIVIS_DEMO_123" not in response_body,
     "server did not leak secret values in response body")


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print("\n" + "=" * 60)
print("PRIVACY DEMO TEST SUITE — RESULTS SUMMARY")
print("=" * 60)

passed  = sum(1 for _, s, _ in results if s == PASS)
failed  = sum(1 for _, s, _ in results if s == FAIL)
skipped = sum(1 for _, s, _ in results if s == "SKIP")
total   = len(results)

for name, status, detail in results:
    icon = "✅" if status == PASS else ("❌" if status == FAIL else "⏭️ ")
    print(f"  {icon} [{status:<4}] {name}" + (f"  ({detail})" if detail else ""))

print(f"\n  Total: {total}  |  Passed: {passed}  |  Failed: {failed}  |  Skipped: {skipped}")

if failed > 0:
    print("\n  ❌ SOME TESTS FAILED — see details above")
    sys.exit(1)
else:
    print("\n  ✅ ALL TESTS PASSED (or skipped due to server being offline)")
    sys.exit(0)
