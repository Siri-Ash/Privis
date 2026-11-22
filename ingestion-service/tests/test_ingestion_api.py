"""Integration tests for POST Telemetry Ingestion, Deduplication, Auth, and Egress Proof."""

import os
import sys
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.main import app
from app.database.connection import SessionLocal, create_tables_if_not_exist
from app.database.models import Tenant, Collector, TelemetryEvent, IngestionAudit
from app.core.security import hash_api_key

client = TestClient(app)

FLIPKART_API_KEY = "privis_test_flipkart_secret_key"
AMAZON_API_KEY = "privis_test_amazon_secret_key"


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    """Ensure database tables and test fixtures exist."""
    create_tables_if_not_exist()
    db = SessionLocal()
    try:
        # Clear previous test data
        db.query(IngestionAudit).delete()
        db.query(TelemetryEvent).delete()
        db.query(Collector).delete()
        db.query(Tenant).delete()
        db.commit()

        # Create Tenant 1 (Flipkart)
        t1 = Tenant(id="tenant-flipkart-uuid", name="Flipkart Test", region="ap-south-1")
        db.add(t1)
        c1 = Collector(
            id="col-flipkart-01",
            tenant_id=t1.id,
            collector_name="Flipkart Blr Collector",
            api_key_hash=hash_api_key(FLIPKART_API_KEY),
            region="bengaluru",
            status="offline",
            version="1.0.0",
        )
        db.add(c1)

        # Create Tenant 2 (Amazon)
        t2 = Tenant(id="tenant-amazon-uuid", name="Amazon Test", region="ap-south-1")
        db.add(t2)
        c2 = Collector(
            id="col-amazon-01",
            tenant_id=t2.id,
            collector_name="Amazon Mum Collector",
            api_key_hash=hash_api_key(AMAZON_API_KEY),
            region="mumbai",
            status="offline",
            version="1.0.0",
        )
        db.add(c2)

        db.commit()
    finally:
        db.close()


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_auth_missing_api_key():
    response = client.post("/api/v1/telemetry", json={})
    assert response.status_code == 401
    assert "Missing API Key" in response.json()["detail"]


def test_auth_invalid_api_key():
    headers = {"X-API-Key": "invalid_random_key_12345"}
    response = client.post("/api/v1/telemetry", json={}, headers=headers)
    assert response.status_code == 401
    assert "Invalid or deactivated" in response.json()["detail"]


def test_successful_post_telemetry():
    headers = {"X-API-Key": FLIPKART_API_KEY}
    payload = {
        "schema_version": "1.0",
        "payload_id": "payload-fk-1001",
        "collector_id": "col-flipkart-01",
        "event_time": "2026-11-20T12:00:00Z",
        "source_timezone": "Asia/Kolkata",
        "source_id": "server-blr-checkout-01",
        "metrics": {
            "cpu_usage": 88.5,
            "memory_usage": 72.1,
            "disk_usage": 60.0,
            "latency": 115.0,
            "packet_loss": 0.5,
            "bandwidth": 450.0
        },
        "health_state": "Good",
        "event_category": "infrastructure",
        "severity": "medium",
        "alert_context": "Checkout node operating within normal boundaries"
    }

    response = client.post("/api/v1/telemetry", json=payload, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "accepted"
    assert data["payload_id"] == "payload-fk-1001"


def test_duplicate_delivery_prevention():
    """Resending the exact same payload must be acknowledged as duplicate without adding a second record."""
    headers = {"X-API-Key": FLIPKART_API_KEY}
    payload = {
        "schema_version": "1.0",
        "payload_id": "payload-fk-1001",  # Same payload_id
        "collector_id": "col-flipkart-01",
        "event_time": "2026-11-20T12:00:00Z",
        "source_timezone": "Asia/Kolkata",
        "source_id": "server-blr-checkout-01",
        "metrics": {"cpu_usage": 88.5},
        "health_state": "Good",
        "event_category": "infrastructure",
        "severity": "medium",
        "alert_context": "Duplicate test retry"
    }

    response = client.post("/api/v1/telemetry", json=payload, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "duplicate"
    assert "Duplicate delivery acknowledged" in data["message"]


def test_sensitive_field_rejection():
    """Payloads attempting to send unapproved or sensitive fields (passwords, raw logs) must be rejected."""
    headers = {"X-API-Key": FLIPKART_API_KEY}

    # Attempt 1: Raw log in body (extra field)
    payload_with_raw_log = {
        "schema_version": "1.0",
        "payload_id": "payload-leak-01",
        "collector_id": "col-flipkart-01",
        "event_time": "2026-11-20T12:05:00Z",
        "source_timezone": "UTC",
        "source_id": "server-01",
        "metrics": {"cpu_usage": 45.0},
        "health_state": "Good",
        "event_category": "infrastructure",
        "severity": "low",
        "raw_logs": "ERROR: database connection failed with secret=pass123"  # FORBIDDEN
    }
    resp1 = client.post("/api/v1/telemetry", json=payload_with_raw_log, headers=headers)
    assert resp1.status_code == 422
    assert "Extra inputs are not permitted" in resp1.json()["message"]

    # Attempt 2: Password inside metrics
    payload_with_password = {
        "schema_version": "1.0",
        "payload_id": "payload-leak-02",
        "collector_id": "col-flipkart-01",
        "event_time": "2026-11-20T12:05:00Z",
        "source_timezone": "UTC",
        "source_id": "server-01",
        "metrics": {"admin_password": "secret_text"},
        "health_state": "Good",
        "event_category": "infrastructure",
        "severity": "low",
    }
    resp2 = client.post("/api/v1/telemetry", json=payload_with_password, headers=headers)
    assert resp2.status_code == 422
    assert "Sensitive or confidential metric" in resp2.json()["message"]


def test_collector_heartbeat():
    headers = {"X-API-Key": FLIPKART_API_KEY}
    hb_payload = {
        "collector_id": "col-flipkart-01",
        "collector_cpu_usage": 14.5,
        "collector_memory_usage": 42.0,
        "collector_status": "healthy"
    }
    response = client.post("/api/v1/heartbeat", json=hb_payload, headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "acknowledged"

    # Verify status endpoint reflects online state
    status_resp = client.get("/collectors/col-flipkart-01/status", headers=headers)
    assert status_resp.status_code == 200
    status_data = status_resp.json()
    assert status_data["status"] == "online"
    assert status_data["latest_metrics"]["cpu_usage"] == 14.5


def test_tenant_isolation():
    """Telemetry sent by Flipkart must NEVER be visible to Amazon."""
    # Send Amazon telemetry
    amazon_headers = {"X-API-Key": AMAZON_API_KEY}
    amz_payload = {
        "schema_version": "1.0",
        "payload_id": "payload-amz-2001",
        "collector_id": "col-amazon-01",
        "event_time": "2026-11-20T12:10:00Z",
        "source_timezone": "Asia/Kolkata",
        "source_id": "amazon-prime-video-node-1",
        "metrics": {"bandwidth": 1200.0, "latency": 15.0},
        "health_state": "Excellent",
        "event_category": "application",
        "severity": "low",
    }
    resp = client.post("/api/v1/telemetry", json=amz_payload, headers=amazon_headers)
    assert resp.status_code == 200

    # Query telemetry as Flipkart
    fk_headers = {"X-API-Key": FLIPKART_API_KEY}
    fk_query = client.get("/telemetry", headers=fk_headers)
    assert fk_query.status_code == 200
    fk_data = fk_query.json()
    assert fk_data["tenant_name"] == "Flipkart Test"
    # Ensure none of Amazon's records are present in Flipkart's feed
    for ev in fk_data["events"]:
        assert ev["payload_id"] != "payload-amz-2001"
        assert ev["source_id"] != "amazon-prime-video-node-1"

    # Query telemetry as Amazon
    amz_query = client.get("/telemetry", headers=amazon_headers)
    assert amz_query.status_code == 200
    amz_data = amz_query.json()
    assert amz_data["tenant_name"] == "Amazon Test"
    assert any(ev["payload_id"] == "payload-amz-2001" for ev in amz_data["events"])
