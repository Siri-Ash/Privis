"""Direct unit and pipeline tests for Telemetry Ingestion, Deduplication, and Egress Audit."""

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal, create_tables_if_not_exist
from app.database.models import Tenant, Collector, TelemetryEvent, IngestionAudit, TelemetrySource, CollectorHeartbeat
from app.core.security import hash_api_key, verify_api_key
from app.authentication.auth import AuthenticatedCollector
from app.processing.ingestion import process_telemetry_payload

FLIPKART_RAW_KEY = "privis_secret_key_flipkart_2026"
AMAZON_RAW_KEY = "privis_secret_key_amazon_2026"


def run_pipeline_tests():
    print("=" * 65)
    print("STARTING DIRECT PIPELINE & DATABASE INTEGRATION TESTS")
    print("=" * 65)

    # 1. Initialize Tables
    create_tables_if_not_exist()
    db = SessionLocal()

    try:
        # Reset tables for clean test run
        db.query(IngestionAudit).delete()
        db.query(TelemetryEvent).delete()
        db.query(CollectorHeartbeat).delete()
        db.query(TelemetrySource).delete()
        db.query(Collector).delete()
        db.query(Tenant).delete()
        db.commit()

        # 2. Seed Test Tenants and Collectors
        tenant_fk = db.query(Tenant).filter(Tenant.name == "Flipkart").first()
        if not tenant_fk:
            tenant_fk = Tenant(id="tenant-fk-1", name="Flipkart", region="ap-south-1")
            db.add(tenant_fk)
            db.flush()

        col_fk = Collector(
            id="col-fk-blr-1",
            tenant_id=tenant_fk.id,
            collector_name="Flipkart Blr",
            api_key_hash=hash_api_key(FLIPKART_RAW_KEY),
            region="bengaluru",
            status="offline",
            version="1.0.0",
        )
        db.add(col_fk)

        # Also register demo collector so dev keys are always present
        demo_key = "privis_key_flipkart_bengaluru_secret"
        col_demo = Collector(
            id="col-flipkart-blr-01",
            tenant_id=tenant_fk.id,
            collector_name="Flipkart Bengaluru DC Collector",
            api_key_hash=hash_api_key(demo_key),
            region="bengaluru",
            status="online",
            version="1.0.0",
        )
        db.add(col_demo)

        tenant_amz = Tenant(id="tenant-amz-2", name="Amazon", region="ap-south-1")
        db.add(tenant_amz)

        col_amz = Collector(
            id="col-amz-mum-2",
            tenant_id=tenant_amz.id,
            collector_name="Amazon Mum",
            api_key_hash=hash_api_key(AMAZON_RAW_KEY),
            region="mumbai",
            status="offline",
            version="1.0.0",
        )
        db.add(col_amz)
        db.commit()

        # Auth context for Flipkart
        auth_fk = AuthenticatedCollector(collector=col_fk, tenant=tenant_fk)
        auth_amz = AuthenticatedCollector(collector=col_amz, tenant=tenant_amz)

        print("[TEST 1] Authentication and API Key Verification...")
        assert verify_api_key(FLIPKART_RAW_KEY, col_fk.api_key_hash) is True
        assert verify_api_key("wrong_password", col_fk.api_key_hash) is False
        print(" -> [PASS] API key constant-time hashing & verification works correctly.")

        # 3. Test Valid Telemetry Ingestion POST
        print("\n[TEST 2] Processing Valid Telemetry Payload (Version 1.0)...")
        valid_payload = {
            "schema_version": "1.0",
            "payload_id": "payload-fk-uuid-101",
            "collector_id": "col-fk-blr-1",
            "event_time": "2026-11-20T12:00:00Z",
            "source_timezone": "Asia/Kolkata",
            "source_id": "server-blr-checkout-01",
            "metrics": {
                "cpu_usage": 91.2,
                "memory_usage": 74.5,
                "disk_usage": 62.0,
                "latency": 110.0,
                "packet_loss": 1.2,
                "bandwidth": 500.0,
            },
            "health_state": "Fair",
            "event_category": "infrastructure",
            "severity": "high",
            "alert_context": "CPU usage spike during flash sale event",
        }

        resp, status_code = process_telemetry_payload(valid_payload, auth_fk, db)
        assert status_code == 200
        assert resp.status == "accepted"
        assert resp.payload_id == "payload-fk-uuid-101"

        # Verify DB insertion
        ev = db.query(TelemetryEvent).filter(TelemetryEvent.payload_id == "payload-fk-uuid-101").first()
        assert ev is not None
        assert ev.tenant_id == tenant_fk.id
        assert ev.metrics["cpu_usage"] == 91.2
        assert ev.health_state == "Fair"
        assert ev.severity == "high"

        # Verify collector status updated to online
        assert col_fk.status == "online"
        assert col_fk.last_seen is not None

        # Verify audit log recorded for Egress Proof
        audit = db.query(IngestionAudit).filter(IngestionAudit.payload_id == "payload-fk-uuid-101").first()
        assert audit is not None
        assert audit.decision == "accepted"
        assert "schema_version" in audit.fields_transferred["approved_fields"]
        print(" -> [PASS] Telemetry event committed to DB, collector online, audit log stored.")

        # 4. Test Duplicate Delivery Idempotency
        print("\n[TEST 3] Duplicate Telemetry Delivery Idempotency...")
        resp2, status_code2 = process_telemetry_payload(valid_payload, auth_fk, db)
        assert status_code2 == 200
        assert resp2.status == "duplicate"

        # Verify only 1 record exists in telemetry_events
        event_count = db.query(TelemetryEvent).filter(TelemetryEvent.payload_id == "payload-fk-uuid-101").count()
        assert event_count == 1
        print(" -> [PASS] Duplicate delivery caught; zero duplicate rows inserted in telemetry_events.")

        # 5. Test Sensitive Field / Disallowed Data Rejection
        print("\n[TEST 4] Sensitive Field Rejection (Data Policy Enforcement)...")
        leaked_payload = valid_payload.copy()
        leaked_payload["payload_id"] = "payload-leak-attempt-01"
        leaked_payload["raw_logs"] = "FATAL: db connection timeout on user=root secret=pass123"

        resp_leak, status_leak = process_telemetry_payload(leaked_payload, auth_fk, db)
        assert status_leak == 422
        assert resp_leak.status == "rejected"

        # Verify leaked payload was NOT stored in telemetry_events
        leaked_ev = db.query(TelemetryEvent).filter(TelemetryEvent.payload_id == "payload-leak-attempt-01").first()
        assert leaked_ev is None

        # Verify rejection was audited
        audit_rej = db.query(IngestionAudit).filter(IngestionAudit.payload_id == "payload-leak-attempt-01").first()
        assert audit_rej is not None
        assert audit_rej.decision == "rejected"
        print(" -> [PASS] Payload with unapproved raw logs rejected with 422; audited; not stored.")

        # 6. Test Multi-Tenant Isolation
        print("\n[TEST 5] Multi-Tenant Data Separation...")
        amz_payload = {
            "schema_version": "1.0",
            "payload_id": "payload-amz-501",
            "collector_id": "col-amz-mum-2",
            "event_time": "2026-11-20T12:05:00Z",
            "source_timezone": "Asia/Kolkata",
            "source_id": "amz-prod-ec2-01",
            "metrics": {"bandwidth": 2000.0, "latency": 25.0},
            "health_state": "Good",
            "event_category": "network",
            "severity": "low",
        }
        resp_amz, status_amz = process_telemetry_payload(amz_payload, auth_amz, db)
        assert status_amz == 200
        assert resp_amz.status == "accepted"

        # Query Flipkart's events: must NOT contain Amazon's event
        fk_events = db.query(TelemetryEvent).filter(TelemetryEvent.tenant_id == tenant_fk.id).all()
        assert all(e.payload_id != "payload-amz-501" for e in fk_events)

        amz_events = db.query(TelemetryEvent).filter(TelemetryEvent.tenant_id == tenant_amz.id).all()
        assert any(e.payload_id == "payload-amz-501" for e in amz_events)
        print(" -> [PASS] Tenant isolation verified: Flipkart queries cannot see Amazon telemetry.")

        print("\n" + "=" * 65)
        print("ALL PIPELINE & INTEGRATION CHECKS COMPLETED SUCCESSFULLY!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    run_pipeline_tests()
