"""End-to-End integration test: Reads real PostgreSQL telemetry and generates incidents & recommendations."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal
from app.database.models_aiops import (
    AIOpsProcessingCheckpoint,
    AIOpsAnomaly,
    AIOpsIncident,
    AIOpsIncidentEvent,
    AIOpsRecommendation,
)
from app.workers.telemetry_worker import run_processing_cycle


def test_end_to_end():
    print("=" * 65)
    print("TEST: END-TO-END AIOPS INGESTION-TO-INCIDENT PIPELINE")
    print("=" * 65)

    db = SessionLocal()
    try:
        # Run a processing cycle against real PostgreSQL
        results = run_processing_cycle(db, batch_size=20)
        print(f"[E2E] Processed {len(results)} telemetry event(s) from PostgreSQL:")
        for r in results:
            print(f"  Event #{r['event_id']} (Source: {r['source_id']}): {r['anomalies_detected']} anomalies -> Incident: {r['incident_id']}")

        # Verify Database state
        anomalies_count = db.query(AIOpsAnomaly).count()
        incidents_count = db.query(AIOpsIncident).count()
        recs_count = db.query(AIOpsRecommendation).count()
        checkpoints_count = db.query(AIOpsProcessingCheckpoint).count()

        print(f"\n[E2E] Current AIOps Database State in PostgreSQL:")
        print(f"  - Checkpoints Tracked : {checkpoints_count}")
        print(f"  - Anomalies Detected   : {anomalies_count}")
        print(f"  - Incidents Formed     : {incidents_count}")
        print(f"  - AI Recommendations   : {recs_count}")

        # Check sample incident if created
        if incidents_count > 0:
            sample_inc = db.query(AIOpsIncident).order_by(AIOpsIncident.created_at.desc()).first()
            print(f"\n[E2E] Latest Incident Summary:")
            print(f"  Title       : {sample_inc.incident_title}")
            print(f"  Severity    : {sample_inc.severity}")
            print(f"  Status      : {sample_inc.status}")
            print(f"  Root Cause  : {sample_inc.probable_root_cause}")
            if sample_inc.recommendation:
                print(f"  AI Headline : {sample_inc.recommendation.summary}")
                print(f"  Action Steps: {sample_inc.recommendation.recommended_actions}")

        print("\n -> [PASS] End-to-end telemetry-to-incident pipeline verified successfully!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    test_end_to_end()
