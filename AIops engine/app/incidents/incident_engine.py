"""Incident Lifecycle and Clustering Engine for Privis AIOps."""

from datetime import datetime, timezone, timedelta
from typing import List, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.models_aiops import (
    AIOpsAnomaly,
    AIOpsIncident,
    AIOpsIncidentEvent,
    generate_uuid,
    get_utc_now,
)
from app.detection.detector_interface import DetectionResult
from app.correlation.correlation_engine import correlate_anomalies
from app.root_cause.rca_engine import analyze_root_cause
from app.config import settings


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def cluster_and_persist_incident(
    db: Session,
    tenant_id: str,
    collector_id: str,
    source_id: str,
    telemetry_event_id: int,
    detected_anomalies: List[DetectionResult],
    event_time: datetime,
) -> Optional[AIOpsIncident]:
    """Persists anomalies, correlates them, and assigns them to an open incident.
    
    If an open incident already exists for this source within the correlation window,
    merges the new anomalies into it; otherwise creates a new incident.
    """
    if not detected_anomalies:
        return None

    # 1. Persist each individual anomaly record in PostgreSQL
    anomaly_records = []
    for d in detected_anomalies:
        rec = AIOpsAnomaly(
            id=generate_uuid(),
            tenant_id=tenant_id,
            telemetry_event_id=telemetry_event_id,
            collector_id=collector_id,
            source_id=source_id,
            metric_name=d.metric_name,
            observed_value=d.observed_value,
            expected_value=d.expected_value,
            baseline_median=d.evidence.get("baseline_median"),
            baseline_mad=d.evidence.get("baseline_mad"),
            anomaly_score=d.anomaly_score,
            severity=d.severity,
            detection_method=d.detection_method,
            supporting_features=d.evidence,
            detected_at=event_time,
        )
        db.add(rec)
        anomaly_records.append(rec)
    db.flush()

    # 2. Correlate anomalies & produce root-cause analysis
    corr_group = correlate_anomalies(
        tenant_id=tenant_id,
        source_id=source_id,
        event_id=telemetry_event_id,
        detected_anomalies=detected_anomalies,
        event_time=event_time,
    )
    rca = analyze_root_cause(
        source_id=source_id,
        anomalies=corr_group.anomalies,
        pattern=corr_group.correlation_pattern,
    )

    # 3. Check for existing open incident for this source within correlation window
    cutoff = event_time - timedelta(minutes=settings.CORRELATION_TIME_WINDOW_MINUTES)
    existing_incident = (
        db.query(AIOpsIncident)
        .filter(
            AIOpsIncident.tenant_id == tenant_id,
            AIOpsIncident.status.in_(["open", "investigating", "acknowledged"]),
            AIOpsIncident.last_seen >= cutoff,
        )
        .order_by(desc(AIOpsIncident.last_seen))
        .first()
    )

    if existing_incident:
        # Merge into existing incident
        incident = existing_incident
        incident.last_seen = event_time
        incident.updated_at = get_utc_now()
        incident.probable_root_cause = rca.probable_root_cause
        incident.confidence = rca.confidence

        # Upgrade severity if the new batch is higher severity
        if SEVERITY_ORDER.get(corr_group.suggested_severity, 0) > SEVERITY_ORDER.get(incident.severity, 0):
            incident.severity = corr_group.suggested_severity

        # Add affected source if not already present
        sources = list(incident.affected_sources) if incident.affected_sources else []
        if source_id not in sources:
            sources.append(source_id)
            incident.affected_sources = sources
    else:
        # Create brand-new incident
        incident = AIOpsIncident(
            id=generate_uuid(),
            tenant_id=tenant_id,
            incident_title=corr_group.suggested_title,
            description=f"Automated incident triggered by {len(detected_anomalies)} correlated anomalies on {source_id}.",
            severity=corr_group.suggested_severity,
            status="open",
            probable_root_cause=rca.probable_root_cause,
            confidence=rca.confidence,
            affected_sources=[source_id],
            first_seen=event_time,
            last_seen=event_time,
            created_at=get_utc_now(),
            updated_at=get_utc_now(),
        )
        db.add(incident)
        db.flush()

    # 4. Link anomalies to incident via junction table (aiops_incident_events)
    for a in anomaly_records:
        rel = AIOpsIncidentEvent(
            tenant_id=tenant_id,
            incident_id=incident.id,
            anomaly_id=a.id,
            telemetry_event_id=telemetry_event_id,
            relationship_type="root_cause" if a.metric_name == rca.suspected_trigger_metric else "contributing_factor",
        )
        db.add(rel)
    db.flush()

    return incident
