"""Direct integration test runner using httpx.AsyncClient."""

import asyncio
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import httpx
from app.main import app
from app.database.connection import SessionLocal, create_tables_if_not_exist
from app.database.models import Tenant, Collector, TelemetryEvent, IngestionAudit
from app.core.security import hash_api_key

FLIPKART_API_KEY = "privis_test_flipkart_secret_key"
AMAZON_API_KEY = "privis_test_amazon_secret_key"


def setup_fixtures():
    create_tables_if_not_exist()
    db = SessionLocal()
    try:
        db.query(IngestionAudit).delete()
        db.query(TelemetryEvent).delete()
        db.query(Collector).delete()
        db.query(Tenant).delete()
        db.commit()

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


async def run_all_tests():
    print("=" * 60, flush=True)
    print("RUNNING INGESTION PIPELINE INTEGRATION TESTS", flush=True)
    print("=" * 60, flush=True)
    setup_fixtures()
    print("[SETUP] Fixtures created", flush=True)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        print("[HTTPX] Client initialized", flush=True)
        # 1. Health Check
        r = await client.get("/health")
        assert r.status_code == 200 and r.json()["status"] == "healthy"
        print("[PASS] Test 1: Service Health Check (/health)", flush=True)

        # 2. Missing Auth
        r = await client.post("/api/v1/telemetry", json={})
        assert r.status_code == 401
        print("[PASS] Test 2: Missing API Key rejection (401)")

        # 3. Invalid Auth
        r = await client.post("/api/v1/telemetry", json={}, headers={"X-API-Key": "wrong_key"})
        assert r.status_code == 401
        print("[PASS] Test 3: Invalid API Key rejection (401)")

        # 4. Successful Telemetry Ingestion (Flipkart)
        fk_headers = {"X-API-Key": FLIPKART_API_KEY}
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
        r = await client.post("/api/v1/telemetry", json=payload, headers=fk_headers)
        assert r.status_code == 200 and r.json()["status"] == "accepted"
        print("[PASS] Test 4: Successful Telemetry Ingestion POST (accepted ACK)")

        # 5. Duplicate Delivery Idempotency
        r = await client.post("/api/v1/telemetry", json=payload, headers=fk_headers)
        assert r.status_code == 200 and r.json()["status"] == "duplicate"
        print("[PASS] Test 5: Idempotent Duplicate Delivery (duplicate ACK)")

        # 6. Sensitive Field Rejection
        leak_payload = payload.copy()
        leak_payload["payload_id"] = "payload-leak-999"
        leak_payload["raw_logs"] = "password=supersecret"  # Disallowed
        r = await client.post("/api/v1/telemetry", json=leak_payload, headers=fk_headers)
        assert r.status_code == 422
        print("[PASS] Test 6: Sensitive / Unapproved Field Rejection (422)")

        # 7. Collector Heartbeat & Status
        hb_payload = {
            "collector_id": "col-flipkart-01",
            "collector_cpu_usage": 14.5,
            "collector_memory_usage": 42.0,
            "collector_status": "healthy"
        }
        r = await client.post("/api/v1/heartbeat", json=hb_payload, headers=fk_headers)
        assert r.status_code == 200 and r.json()["status"] == "acknowledged"

        r = await client.get("/collectors/col-flipkart-01/status", headers=fk_headers)
        assert r.status_code == 200 and r.json()["status"] == "online"
        print("[PASS] Test 7: Collector Heartbeat & Online Status Tracking")

        # 8. Tenant Isolation
        amz_headers = {"X-API-Key": AMAZON_API_KEY}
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
        r = await client.post("/api/v1/telemetry", json=amz_payload, headers=amz_headers)
        assert r.status_code == 200

        # Query Flipkart telemetry
        r = await client.get("/telemetry", headers=fk_headers)
        events = r.json()["events"]
        assert all(ev["payload_id"] != "payload-amz-2001" for ev in events)
        print("[PASS] Test 8: Strict Tenant Isolation (Zero cross-tenant data leakage)")

        # 9. Egress Proof Audit Trail
        r = await client.get("/audit", headers=fk_headers)
        audit_logs = r.json()["audit_logs"]
        assert len(audit_logs) >= 2
        print(f"[PASS] Test 9: Egress Proof Audit Trail ({len(audit_logs)} audit records verified)")

    print("=" * 60)
    print("ALL 9 INTEGRATION TESTS PASSED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(run_all_tests())
