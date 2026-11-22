"""Recommendation engine that generates and persists AI explanations in PostgreSQL."""

from typing import Optional
from sqlalchemy.orm import Session

from app.database.models_existing import TelemetryEvent
from app.database.models_aiops import (
    AIOpsIncident,
    AIOpsAnomaly,
    AIOpsIncidentEvent,
    AIOpsRecommendation,
    generate_uuid,
    get_utc_now,
)
from app.llm.llm_client import query_llm
from app.config import settings


def generate_and_persist_recommendation(
    db: Session,
    incident_id: str,
) -> Optional[AIOpsRecommendation]:
    """Generates an AI explanation and recommendations for an incident and saves it in PostgreSQL."""
    incident = db.query(AIOpsIncident).filter(AIOpsIncident.id == incident_id).first()
    if not incident:
        return None

    # Check if recommendation already generated
    existing = db.query(AIOpsRecommendation).filter(AIOpsRecommendation.incident_id == incident.id).first()
    # Only skip re-generation if no new anomalies could change the analysis
    # (i.e., do NOT short-circuit; always refresh when incident has linked anomalies)

    # Gather linked anomalies
    events = (
        db.query(AIOpsAnomaly)
        .join(AIOpsIncidentEvent, AIOpsIncidentEvent.anomaly_id == AIOpsAnomaly.id)
        .filter(AIOpsIncidentEvent.incident_id == incident.id)
        .all()
    )

    anomalies_summary = [
        {
            "metric_name": a.metric_name,
            "observed_value": a.observed_value,
            "expected_value": a.expected_value,
            "severity": a.severity,
            "detection_method": a.detection_method,
        }
        for a in events
    ]

    # Gather cleaned logs from linked telemetry events
    telemetry_events = (
        db.query(TelemetryEvent)
        .join(AIOpsIncidentEvent, AIOpsIncidentEvent.telemetry_event_id == TelemetryEvent.id)
        .filter(AIOpsIncidentEvent.incident_id == incident.id)
        .all()
    )
    cleaned_logs = []
    for te in telemetry_events:
        m = te.metrics or {}
        l = m.get("logs") if isinstance(m, dict) else None
        if isinstance(l, dict):
            if l.get("redacted_events") and isinstance(l["redacted_events"], list):
                cleaned_logs.extend(l["redacted_events"])
            elif l.get("events") and isinstance(l["events"], list):
                cleaned_logs.extend(l["events"])
            elif l.get("summary"):
                cleaned_logs.append({"summary": l["summary"]})

    payload = {
        "incident_id": incident.id,
        "incident_title": incident.incident_title,
        "severity": incident.severity,
        "status": incident.status,
        "affected_sources": incident.affected_sources,
        "probable_root_cause": incident.probable_root_cause,
        "anomalies": anomalies_summary,
        "cleaned_logs": cleaned_logs,
    }

    # Query LLM / Reasoning engine
    rec_out = query_llm(payload)

    if existing:
        rec = existing
        rec.summary = rec_out.incident_summary
        rec.what_happened = rec_out.what_happened
        rec.probable_root_cause = rec_out.probable_root_cause
        rec.confidence = rec_out.confidence
        rec.supporting_evidence = rec_out.supporting_evidence
        rec.recommended_actions = rec_out.recommended_actions
        rec.additional_investigation = rec_out.additional_investigation
        rec.generation_status = "completed"
        rec.generated_at = get_utc_now()
    else:
        rec = AIOpsRecommendation(
            id=generate_uuid(),
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            model_name=settings.LLM_MODEL_NAME,
            summary=rec_out.incident_summary,
            what_happened=rec_out.what_happened,
            probable_root_cause=rec_out.probable_root_cause,
            confidence=rec_out.confidence,
            supporting_evidence=rec_out.supporting_evidence,
            recommended_actions=rec_out.recommended_actions,
            additional_investigation=rec_out.additional_investigation,
            generation_status="completed",
            generated_at=get_utc_now(),
        )
        db.add(rec)

    db.commit()
    return rec
