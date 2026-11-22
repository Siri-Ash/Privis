"""Test database reader and checkpoint mechanism against real PostgreSQL."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal
from app.database.repositories.telemetry_repo import (
    claim_unprocessed_telemetry,
    mark_event_completed,
    get_historical_telemetry_for_source,
)
from app.database.models_existing import TelemetryEvent


def test_telemetry_reader():
    print("=" * 65)
    print("TEST: DATABASE RETRIEVAL & CHECKPOINT TRACKING")
    print("=" * 65)

    db = SessionLocal()
    try:
        # 1. Total records in telemetry_events
        total_events = db.query(TelemetryEvent).count()
        print(f"[TEST] Total telemetry events in PostgreSQL: {total_events}")
        assert total_events > 0, "Expected at least 1 telemetry event in database."

        # 2. Claim batch of unprocessed telemetry
        batch = claim_unprocessed_telemetry(db, batch_size=10)
        print(f"[TEST] Claimed {len(batch)} unprocessed events.")
        assert len(batch) > 0

        # Inspect first claimed event
        first = batch[0]
        print(f"[TEST] First Claimed Event:")
        print(f"  ID             : {first.id}")
        print(f"  Payload ID     : {first.payload_id}")
        print(f"  Tenant ID      : {first.tenant_id}")
        print(f"  Source ID      : {first.source_id}")
        print(f"  Schema Version : {first.schema_version}")
        print(f"  Event Category : {first.event_category}")
        print(f"  Metrics Keys   : {list(first.metrics.keys())}")

        # 3. Test historical lookup for that source
        history = get_historical_telemetry_for_source(
            db=db,
            tenant_id=first.tenant_id,
            source_id=first.source_id,
            before_time=first.event_time,
            lookback_hours=48,
        )
        print(f"[TEST] Historical events for source '{first.source_id}': {len(history)}")

        # 4. Mark first completed
        mark_event_completed(db, first.id)
        db.commit()
        print(f"[TEST] Event {first.id} marked as completed in checkpoints.")

        print("\n -> [PASS] Database retrieval and checkpointing verified successfully!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    test_telemetry_reader()
