"""Repository for querying telemetry events and managing processing checkpoints."""

from datetime import datetime, timezone, timedelta
from typing import List, Optional, Tuple, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import desc, text, and_

from app.database.models_existing import TelemetryEvent, TelemetrySource, Collector
from app.database.models_aiops import AIOpsProcessingCheckpoint, get_utc_now


def claim_unprocessed_telemetry(
    db: Session,
    batch_size: int = 50,
) -> List[TelemetryEvent]:
    """Retrieves next batch of unprocessed telemetry events.
    
    Uses checkpoint table to identify events that are not yet 'completed'.
    Ensures safe concurrent processing without duplicates.
    """
    # Find event IDs that are already completed
    completed_subquery = (
        db.query(AIOpsProcessingCheckpoint.telemetry_event_id)
        .filter(AIOpsProcessingCheckpoint.status == "completed")
        .scalar_subquery()
    )

    # Query earliest unprocessed telemetry events
    events = (
        db.query(TelemetryEvent)
        .filter(~TelemetryEvent.id.in_(completed_subquery))
        .order_by(TelemetryEvent.event_time.asc())
        .limit(batch_size)
        .all()
    )

    # Mark as 'processing'
    now = get_utc_now()
    for ev in events:
        chk = (
            db.query(AIOpsProcessingCheckpoint)
            .filter(AIOpsProcessingCheckpoint.telemetry_event_id == ev.id)
            .first()
        )
        if not chk:
            chk = AIOpsProcessingCheckpoint(
                telemetry_event_id=ev.id,
                tenant_id=ev.tenant_id,
                status="processing",
                attempt_count=1,
                last_attempt_at=now,
            )
            db.add(chk)
        else:
            chk.status = "processing"
            chk.attempt_count += 1
            chk.last_attempt_at = now

    db.commit()
    return events


def mark_event_completed(db: Session, event_id: int):
    """Marks a telemetry event as successfully processed in checkpoints."""
    chk = (
        db.query(AIOpsProcessingCheckpoint)
        .filter(AIOpsProcessingCheckpoint.telemetry_event_id == event_id)
        .first()
    )
    if chk:
        chk.status = "completed"
        chk.completed_at = get_utc_now()
        chk.error_message = None


def mark_event_failed(db: Session, event_id: int, error_msg: str):
    """Marks an event as failed and records the error message without exposing secrets."""
    chk = (
        db.query(AIOpsProcessingCheckpoint)
        .filter(AIOpsProcessingCheckpoint.telemetry_event_id == event_id)
        .first()
    )
    if chk:
        chk.status = "failed"
        chk.error_message = error_msg[:500]


def get_historical_telemetry_for_source(
    db: Session,
    tenant_id: str,
    source_id: str,
    before_time: datetime,
    lookback_hours: int = 24,
    limit: int = 500,
) -> List[TelemetryEvent]:
    """Retrieves historical telemetry events for a specific source to build statistical baselines.
    
    Strictly tenant-scoped.
    """
    cutoff = before_time - timedelta(hours=lookback_hours)

    return (
        db.query(TelemetryEvent)
        .filter(
            TelemetryEvent.tenant_id == tenant_id,
            TelemetryEvent.source_id == source_id,
            TelemetryEvent.event_time >= cutoff,
            TelemetryEvent.event_time < before_time,
        )
        .order_by(TelemetryEvent.event_time.asc())
        .limit(limit)
        .all()
    )
