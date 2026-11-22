"""Independent Background Telemetry Processing Worker for Privis AIOps."""

import sys
import os

# Ensure project root is in sys.path when script is executed directly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import traceback
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.database.repositories.telemetry_repo import (
    claim_unprocessed_telemetry,
    mark_event_completed,
    mark_event_failed,
    get_historical_telemetry_for_source,
)
from app.preprocessing.normalizer import normalize_event
from app.detection.detection_coordinator import DetectionCoordinator
from app.incidents.incident_engine import cluster_and_persist_incident
from app.llm.recommendation_engine import generate_and_persist_recommendation
from app.config import settings


coordinator = DetectionCoordinator()


def process_single_event(db: Session, raw_event: Any) -> Dict[str, Any]:
    """Processes a single telemetry event through normalization, ML detection, correlation, and RCA."""
    # 1. Normalize
    norm_event = normalize_event(raw_event)

    # 2. Retrieve & normalize historical readings for baseline
    raw_history = get_historical_telemetry_for_source(
        db=db,
        tenant_id=norm_event.tenant_id,
        source_id=norm_event.source_id,
        before_time=norm_event.event_time,
        lookback_hours=settings.BASELINE_ROLLING_WINDOW_HOURS,
    )
    norm_history = [normalize_event(h) for h in raw_history]

    # 3. Execute 3-Tier Anomaly Detectors
    anomalies = coordinator.evaluate_event(norm_event, norm_history)

    incident = None
    recommendation = None

    # 4. If anomalies detected, correlate and update/create incident
    if anomalies:
        incident = cluster_and_persist_incident(
            db=db,
            tenant_id=norm_event.tenant_id,
            collector_id=norm_event.collector_id,
            source_id=norm_event.source_id,
            telemetry_event_id=norm_event.event_id,
            detected_anomalies=anomalies,
            event_time=norm_event.event_time,
        )
        if incident:
            # 5. Generate AI Explanation & Recommendations
            recommendation = generate_and_persist_recommendation(db, incident.id)

    # 6. Mark checkpoint completed
    mark_event_completed(db, norm_event.event_id)
    db.commit()

    return {
        "event_id": norm_event.event_id,
        "tenant_id": norm_event.tenant_id,
        "source_id": norm_event.source_id,
        "anomalies_detected": len(anomalies),
        "incident_id": incident.id if incident else None,
        "recommendation_id": recommendation.id if recommendation else None,
    }


def run_processing_cycle(db: Session, batch_size: int = None) -> List[Dict[str, Any]]:
    """Claims a batch of unprocessed events from PostgreSQL and processes each one."""
    batch = claim_unprocessed_telemetry(db, batch_size=batch_size or settings.WORKER_BATCH_SIZE)
    results = []

    for ev in batch:
        try:
            res = process_single_event(db, ev)
            results.append(res)
        except Exception as exc:
            db.rollback()
            mark_event_failed(db, ev.id, str(exc))
            db.commit()
            print(f"[WORKER ERROR] Event {ev.id} failed: {exc}")
            traceback.print_exc()

    return results


def start_worker_loop():
    """Continuous polling loop for the standalone background daemon."""
    print(f"[{settings.APP_NAME}] Background Worker Daemon started.")
    print(f"Polling database '{settings.DATABASE_URL}' every {settings.WORKER_POLL_INTERVAL_SECONDS}s...")

    while True:
        db = SessionLocal()
        try:
            processed = run_processing_cycle(db)
            if processed:
                print(f"[WORKER] Processed {len(processed)} event(s). Anomalies found: {sum(p['anomalies_detected'] for p in processed)}")
        except Exception as e:
            print(f"[WORKER LOOP ERROR] {e}")
        finally:
            db.close()

        time.sleep(settings.WORKER_POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    start_worker_loop()
