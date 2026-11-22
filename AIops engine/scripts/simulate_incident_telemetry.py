"""Simulates an anomalous telemetry reading and runs the AIOps worker to verify incident generation."""

import sys
import os
import uuid
from datetime import datetime, timezone
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal
from app.database.models_existing import TelemetryEvent, Collector
from app.workers.telemetry_worker import run_processing_cycle
from app.database.models_aiops import AIOpsIncident, AIOpsAnomaly, AIOpsRecommendation


def simulate_and_process():
    print("=" * 65)
    print("SIMULATING INCIDENT TELEMETRY IN POSTGRESQL")
    print("=" * 65)

    db = SessionLocal()
    try:
        col = db.query(Collector).first()
        assert col is not None, "Need an existing collector."

        # Insert a high resource exhaustion anomaly (CPU 98.4%, RAM 95.2%)
        payload_id = str(uuid.uuid4())
        event_time = datetime.now(timezone.utc)
        source_id = "server-blr-checkout-01"

        anomalous_event = TelemetryEvent(
            tenant_id=col.tenant_id,
            collector_id=col.id,
            source_id=source_id,
            payload_id=payload_id,
            schema_version="2.0",
            event_time=event_time,
            received_at=event_time,
            source_timezone="Asia/Kolkata",
            health_state="Poor",
            event_category="infrastructure",
            severity="critical",
            alert_context="Simulated Flash Sale Traffic Spike",
            metrics={
                "checklist": {
                    "cpu": {"overall_usage": 98.4, "temperature": 88.0, "core_count": 8},
                    "ram": {"usage_percent": 95.2, "used_mb": 15500.0, "total_mb": 16384.0},
                    "disks": [{"drive_name": "C:", "usage_percent": 82.0, "read_speed_mbps": 180.0}],
                    "network": [{"interface": "eth0", "download_speed_kbps": 95000.0, "upload_speed_kbps": 32000.0}],
                    "processes": [{"name": "checkout-svc", "cpu_percent": 68.0}, {"name": "postgres", "cpu_percent": 24.0}],
                }
            }
        )
        db.add(anomalous_event)
        db.commit()
        print(f"[SIMULATOR] Inserted anomalous event #{anomalous_event.id} (Payload ID: {payload_id}) into PostgreSQL.")

        # Run AIOps worker processing cycle
        print("[SIMULATOR] Triggering AIOps processing cycle...")
        processed = run_processing_cycle(db, batch_size=10)
        print(f"[SIMULATOR] Worker processed {len(processed)} event(s).")

        # Verify incident and recommendation creation
        latest_inc = db.query(AIOpsIncident).filter(AIOpsIncident.tenant_id == col.tenant_id).order_by(AIOpsIncident.created_at.desc()).first()
        assert latest_inc is not None, "Expected an incident to be created!"
        print(f"\n[AIOPS DETECTED INCIDENT]:")
        print(f"  Incident ID : {latest_inc.id}")
        print(f"  Title       : {latest_inc.incident_title}")
        print(f"  Severity    : {latest_inc.severity}")
        print(f"  Root Cause  : {latest_inc.probable_root_cause}")
        print(f"  Confidence  : {latest_inc.confidence}")

        rec = db.query(AIOpsRecommendation).filter(AIOpsRecommendation.incident_id == latest_inc.id).first()
        assert rec is not None, "Expected AI recommendation to be generated!"
        print(f"\n[AI-GENERATED RECOMMENDATION]:")
        print(f"  Summary     : {rec.summary}")
        print(f"  Explanation : {rec.what_happened}")
        print(f"  Actions     : {rec.recommended_actions}")
        print(f"  Checkpoints : {rec.additional_investigation}")

        print("\n -> [SUCCESS] Full Anomaly -> Correlation -> Incident -> AI Recommendation flow verified!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    simulate_and_process()
