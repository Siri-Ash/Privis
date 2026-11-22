"""Integration test for Schema Version 2.0 (Core Metrics Checklist & Client-Side AES-256-GCM Encryption)."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal, create_tables_if_not_exist
from app.database.models import User, Tenant, Collector, TelemetryEvent, IngestionAudit
from app.core.encryption import generate_master_key, encrypt_log_bundle, decrypt_log_bundle
from app.processing.ingestion import process_telemetry_payload
from app.authentication.auth import AuthenticatedCollector


def run_tests():
    print("=" * 65)
    print("TESTING SCHEMA V2.0: CORE METRICS CHECKLIST & AES-256-GCM LOGS")
    print("=" * 65)

    create_tables_if_not_exist()
    db = SessionLocal()

    try:
        # Get or create Flipkart test collector
        tenant = db.query(Tenant).filter(Tenant.name == "Flipkart").first()
        col = db.query(Collector).filter(Collector.id == "col-flipkart-blr-01").first()
        auth_collector = AuthenticatedCollector(collector=col, tenant=tenant)

        # 1. Test Client-Side AES-256-GCM Encryption
        print("\n[TEST 1] Client-Side AES-256-GCM Log Encryption...")
        raw_logs = [
            {"level": "ERROR", "msg": "Database query timeout on /checkout"},
            {"level": "WARN", "msg": "Disk read queue length > 10"},
        ]
        master_key = generate_master_key()
        encrypted_bundle = encrypt_log_bundle(raw_logs, master_key, key_id="cust-key-01")

        assert encrypted_bundle["mode"] == "client_encrypted"
        assert encrypted_bundle["algorithm"] == "AES-256-GCM"
        assert len(encrypted_bundle["ciphertext"]) > 20
        assert len(encrypted_bundle["nonce_iv"]) > 10

        # Verify Decryption
        decrypted = decrypt_log_bundle(encrypted_bundle, master_key)
        assert len(decrypted) == 2
        assert decrypted[0]["msg"] == "Database query timeout on /checkout"
        print(" -> [PASS] Logs encrypted with AES-256-GCM and verified with customer master key.")

        # 2. Test Processing Schema Version 2.0 Payload
        print("\n[TEST 2] Processing Schema Version 2.0 Payload (Core Metrics Checklist)...")
        v2_payload = {
            "schema_version": "2.0",
            "payload_id": "v2-test-payload-001",
            "collector_id": "col-flipkart-blr-01",
            "event_time": "2026-11-20T12:00:00Z",
            "source_timezone": "Asia/Kolkata",
            "source_id": "server-blr-checkout-01",
            "metrics": {
                "cpu": {
                    "overall_usage": 78.4,
                    "per_core_usage": [75.0, 81.2, 72.0, 85.4],
                    "frequency_mhz": 3200.0,
                    "core_count": 8,
                    "temperature": 52.0,
                },
                "ram": {
                    "total_mb": 16384.0,
                    "used_mb": 11200.0,
                    "available_mb": 5184.0,
                    "usage_percent": 68.3,
                    "cached_mb": 2048.0,
                    "swap_used_mb": 512.0,
                },
                "disks": [
                    {
                        "drive_name": "C:",
                        "total_gb": 512.0,
                        "used_gb": 280.0,
                        "free_gb": 232.0,
                        "usage_percent": 54.6,
                        "read_speed_mbps": 45.2,
                        "write_speed_mbps": 22.8,
                    }
                ],
                "network": [
                    {
                        "interface": "eth0",
                        "ip_address": "192.168.1.100",
                        "download_speed_kbps": 2400.0,
                        "upload_speed_kbps": 850.0,
                        "total_sent_mb": 12500.0,
                        "total_received_mb": 34800.0,
                    }
                ],
                "gpu": [
                    {
                        "gpu_name": "NVIDIA A100",
                        "utilization_percent": 42.0,
                        "vram_total_mb": 40960.0,
                        "vram_used_mb": 16384.0,
                        "temperature": 61.0,
                        "power_consumption_watts": 185.0,
                    }
                ],
                "processes": [
                    {"pid": 1042, "name": "java-checkout-service", "cpu_percent": 45.2, "memory_mb": 4096.0},
                    {"pid": 2088, "name": "postgres", "cpu_percent": 22.1, "memory_mb": 2048.0},
                ],
                "system": {
                    "os": "Linux",
                    "os_version": "Ubuntu 22.04.3 LTS",
                    "hostname": "prod-checkout-node-01",
                    "architecture": "x86_64",
                    "uptime_seconds": 864000.0,
                },
                "battery": None,
                "thermals": {"cpu_temp": 52.0, "gpu_temp": 61.0, "disk_temp": 39.0},
            },
            "logs": encrypted_bundle,  # Zero-knowledge encrypted log payload
            "health_state": "Good",
            "event_category": "infrastructure",
            "severity": "medium",
            "alert_context": "V2 Checklist with encrypted operational logs",
        }

        resp, status_code = process_telemetry_payload(v2_payload, auth_collector, db)
        assert status_code == 200
        assert resp.status == "accepted"
        assert resp.payload_id == "v2-test-payload-001"

        # Verify DB contents
        ev = db.query(TelemetryEvent).filter(TelemetryEvent.payload_id == "v2-test-payload-001").first()
        assert ev is not None
        assert ev.schema_version == "2.0"
        assert ev.metrics["checklist"]["cpu"]["overall_usage"] == 78.4
        assert ev.metrics["checklist"]["gpu"][0]["gpu_name"] == "NVIDIA A100"
        assert ev.metrics["logs"]["mode"] == "client_encrypted"
        assert "ciphertext" in ev.metrics["logs"]

        # Verify Egress Proof Audit Table
        audit = db.query(IngestionAudit).filter(IngestionAudit.payload_id == "v2-test-payload-001").first()
        assert audit is not None
        assert "metrics.cpu" in audit.fields_transferred["approved_fields"]
        assert "metrics.gpu" in audit.fields_transferred["approved_fields"]
        assert "metrics.logs.client_encrypted" in audit.fields_transferred["approved_fields"]
        print(" -> [PASS] Schema V2.0 accepted: Core Hardware Checklist & Encrypted logs stored.")

        # 3. Test Backward Compatibility: Schema Version 1.0 Still Works
        print("\n[TEST 3] Backward Compatibility: Schema V1.0 Flat Metrics...")
        v1_payload = {
            "schema_version": "1.0",
            "payload_id": "v1-compat-test-001",
            "collector_id": "col-flipkart-blr-01",
            "event_time": "2026-11-20T12:00:00Z",
            "source_timezone": "Asia/Kolkata",
            "source_id": "server-blr-checkout-01",
            "metrics": {"cpu_usage": 60.0, "latency": 45.0},
            "health_state": "Good",
            "event_category": "infrastructure",
            "severity": "low",
        }
        resp1, status_code1 = process_telemetry_payload(v1_payload, auth_collector, db)
        assert status_code1 == 200
        assert resp1.status == "accepted"
        print(" -> [PASS] Schema V1.0 remains fully functional (Backward compatible).")

        print("\n" + "=" * 65)
        print("ALL V2 METRICS & ENCRYPTION TESTS COMPLETED WITH 100% SUCCESS!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    run_tests()
