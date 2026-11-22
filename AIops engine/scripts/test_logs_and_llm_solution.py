"""End-to-End Verification: Cleaned Logs Ingestion + LLM Root-Cause Solution Generation.

Demonstrates:
1. Collector sends telemetry with cleaned / sanitized operational logs.
2. Ingestion stores the event and logs in PostgreSQL.
3. AIOps Engine extracts the cleaned logs alongside metric anomalies.
4. The LLM synthesizes metric behavior + cleaned log messages to diagnose the root cause and provide targeted remediation.
5. Displays the cleaned logs and the LLM's solution for the user.
"""

import sys
import os
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from sqlalchemy.orm import Session
from app.database.connection import SessionLocal
from app.database.models_existing import Tenant, Collector, TelemetryEvent
from app.database.models_aiops import AIOpsIncident, AIOpsAnomaly, AIOpsRecommendation
from app.workers.telemetry_worker import process_single_event


def run_logs_and_llm_verification():
    print("=" * 75)
    print("  PRIVIS AIOPS: CLEANED LOGS -> LLM REASONING & REMEDIATION PIPELINE")
    print("=" * 75)

    db: Session = SessionLocal()
    try:
        collector = db.query(Collector).first()
        assert collector is not None, "A valid collector must exist in PostgreSQL."
        tenant = db.query(Tenant).filter(Tenant.id == collector.tenant_id).first()

        now = datetime.now(timezone.utc)
        payload_id = str(uuid.uuid4())
        source_id = "prod-payment-gateway-01"

        # 1. Cleaned / Sanitized logs sent by the collector
        # Notice: PII, passwords, and raw customer secrets are stripped on the collector side!
        cleaned_logs_sample = [
            {
                "timestamp": now.isoformat(),
                "level": "WARN",
                "msg": "HikariPool-1 - Connection pool acquisition time exceeded threshold (4850ms). Active connections: 49/50.",
            },
            {
                "timestamp": now.isoformat(),
                "level": "ERROR",
                "msg": "psycopg2.OperationalError: FATAL: remaining connection slots are reserved for non-replication superuser connections.",
            },
            {
                "timestamp": now.isoformat(),
                "level": "FATAL",
                "msg": "PaymentCheckoutService: Request timed out waiting for database connection pool slot. Cascading 503 Service Unavailable to 142 clients.",
            },
        ]

        # 2. Hardware metrics showing simultaneous spike
        metrics_payload = {
            "checklist": {
                "cpu": {"overall_usage": 97.8, "temperature": 84.5, "core_count": 8, "frequency_mhz": 3100.0},
                "ram": {"usage_percent": 94.2, "used_mb": 15430.0, "total_mb": 16384.0},
                "disks": [{"drive_name": "C:", "usage_percent": 72.0, "read_speed_mbps": 45.0, "write_speed_mbps": 12.0}],
                "network": [{"interface": "eth0", "download_speed_kbps": 42000.0, "upload_speed_kbps": 18500.0}],
                "processes": [
                    {"pid": 4120, "name": "payment-api", "cpu_percent": 74.0, "memory_percent": 48.0},
                    {"pid": 890, "name": "postgres", "cpu_percent": 21.0, "memory_percent": 38.0},
                ],
            },
            "logs": {
                "mode": "redacted_metadata",
                "summary": "Database connection pool exhaustion and cascading checkout timeouts",
                "redacted_events": cleaned_logs_sample,
            },
        }

        # 3. Insert Telemetry Event into PostgreSQL
        telemetry_event = TelemetryEvent(
            tenant_id=tenant.id,
            collector_id=collector.id,
            source_id=source_id,
            payload_id=payload_id,
            schema_version="2.0",
            event_time=now,
            received_at=now,
            source_timezone="UTC",
            health_state="Poor",
            event_category="infrastructure",
            severity="critical",
            alert_context="Cascading payment checkout failures during flash sale",
            metrics=metrics_payload,
        )
        db.add(telemetry_event)
        db.commit()
        db.refresh(telemetry_event)

        print(f"\n[1. INGESTED TELEMETRY EVENT IN POSTGRESQL]")
        print(f"  Event ID       : {telemetry_event.id}")
        print(f"  Tenant         : {tenant.name} ({tenant.id})")
        print(f"  Source Node    : {source_id}")
        print(f"  Severity       : {telemetry_event.severity.upper()}")
        print(f"  Payload ID     : {payload_id}")
        print(f"  Cleaned Logs   : {len(cleaned_logs_sample)} entry/entries captured")

        # 4. Run AIOps Worker Pipeline (Normalization, Detection, RCA, LLM Reasoning)
        print(f"\n[2. RUNNING AIOPS ENGINE WORKER WITH LOG-AWARE REASONING...]")
        res = process_single_event(db, telemetry_event)

        incident_id = res["incident_id"]
        rec_id = res["recommendation_id"]
        print(f"  Anomalies Flagged   : {res['anomalies_detected']}")
        print(f"  Formed Incident ID  : {incident_id}")
        print(f"  AI Recommendation ID: {rec_id}")

        # 5. Retrieve Incident and AI Recommendation
        incident = db.query(AIOpsIncident).filter(AIOpsIncident.id == incident_id).first()
        recommendation = db.query(AIOpsRecommendation).filter(AIOpsRecommendation.id == rec_id).first()

        print("\n" + "=" * 75)
        print("  USER-FACING PRESENTATION: CLEANED LOGS & AI SOLUTION")
        print("=" * 75)

        print("\n[A. CLEANED OPERATIONAL LOGS SHOWN TO USER]:")
        for i, l in enumerate(cleaned_logs_sample, 1):
            print(f"  {i}. [{l['level']:<5}] ({l['timestamp']})")
            print(f"     Message: {l['msg']}")

        print("\n[B. CORRELATED INCIDENT]:")
        print(f"  Title     : {incident.incident_title}")
        print(f"  Severity  : {incident.severity.upper()}")
        print(f"  Status    : {incident.status.upper()}")
        print(f"  Root Cause: {incident.probable_root_cause}")

        print("\n[C. AI/LLM REMEDIATION SOLUTION]:")
        print(f"  Summary               : {recommendation.summary}")
        print(f"  Detailed Diagnosis    : {recommendation.what_happened}")
        print(f"  Identified Root Cause : {recommendation.probable_root_cause}")
        print(f"  Confidence Rating     : {recommendation.confidence.upper()}")
        print("\n  Recommended Action Steps for Engineers:")
        for idx, step in enumerate(recommendation.recommended_actions, 1):
            print(f"    Step {idx}: {step}")

        print("\n  Additional Triage & Investigation:")
        for idx, inv in enumerate(recommendation.additional_investigation, 1):
            print(f"    Check {idx}: {inv}")

        print("\n" + "=" * 75)
        print("  SUCCESS: Cleaned logs successfully ingested, shown to user, and solved by LLM!")
        print("=" * 75)

    finally:
        db.close()


if __name__ == "__main__":
    run_logs_and_llm_verification()
