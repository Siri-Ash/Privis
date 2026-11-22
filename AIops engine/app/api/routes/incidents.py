"""API routes for managing correlated operational incidents."""

from typing import List, Optional
from pydantic import BaseModel
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.connection import get_db
from app.database.models_existing import TelemetryEvent
from app.database.models_aiops import (
    AIOpsIncident,
    AIOpsIncidentEvent,
    AIOpsAnomaly,
    AIOpsRecommendation,
    get_utc_now,
)
from app.llm.recommendation_engine import generate_and_persist_recommendation
from app.api.auth_dep import AuthenticatedUser, get_current_user

router = APIRouter(prefix="/api/v1/aiops/incidents", tags=["Incidents"])


class UpdateIncidentStatusRequest(BaseModel):
    status: str  # open, acknowledged, investigating, resolved


@router.get("", summary="List tenant-scoped incidents")
def list_incidents(
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    limit: int = Query(50, ge=1, le=500),
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(AIOpsIncident).filter(AIOpsIncident.tenant_id == user.tenant_id)
    if status_filter and isinstance(status_filter, str):
        query = query.filter(AIOpsIncident.status == status_filter)
    if severity and isinstance(severity, str):
        query = query.filter(AIOpsIncident.severity == severity)

    limit_int = limit if isinstance(limit, int) else 50
    incidents = query.order_by(desc(AIOpsIncident.last_seen)).limit(limit_int).all()

    return {
        "tenant_id": user.tenant_id,
        "count": len(incidents),
        "incidents": [
            {
                "id": inc.id,
                "incident_title": inc.incident_title,
                "description": inc.description,
                "severity": inc.severity,
                "status": inc.status,
                "probable_root_cause": inc.probable_root_cause,
                "confidence": inc.confidence,
                "affected_sources": inc.affected_sources,
                "first_seen": inc.first_seen.isoformat(),
                "last_seen": inc.last_seen.isoformat(),
                "created_at": inc.created_at.isoformat(),
                "has_recommendation": inc.recommendation is not None,
            }
            for inc in incidents
        ],
    }


@router.get("/{incident_id}", summary="Get detailed incident view with evidence")
def get_incident(
    incident_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(AIOpsIncident)
        .filter(AIOpsIncident.id == incident_id, AIOpsIncident.tenant_id == user.tenant_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found in your tenant scope.")

    # Fetch supporting anomalies via junction table
    linked_events = (
        db.query(AIOpsIncidentEvent, AIOpsAnomaly)
        .join(AIOpsAnomaly, AIOpsIncidentEvent.anomaly_id == AIOpsAnomaly.id)
        .filter(AIOpsIncidentEvent.incident_id == inc.id)
        .all()
    )

    # Fetch associated cleaned logs from underlying telemetry events
    telemetry_events = (
        db.query(TelemetryEvent)
        .join(AIOpsIncidentEvent, AIOpsIncidentEvent.telemetry_event_id == TelemetryEvent.id)
        .filter(AIOpsIncidentEvent.incident_id == inc.id)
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

    anomalies_data = [
        {
            "anomaly_id": a.id,
            "telemetry_event_id": a.telemetry_event_id,
            "source_id": a.source_id,
            "metric_name": a.metric_name,
            "observed_value": a.observed_value,
            "expected_value": a.expected_value,
            "severity": a.severity,
            "relationship_type": ie.relationship_type,
            "detected_at": a.detected_at.isoformat(),
        }
        for ie, a in linked_events
    ]

    rec_data = None
    if inc.recommendation:
        r = inc.recommendation
        rec_data = {
            "summary": r.summary,
            "what_happened": r.what_happened,
            "probable_root_cause": r.probable_root_cause,
            "confidence": r.confidence,
            "supporting_evidence": r.supporting_evidence,
            "recommended_actions": r.recommended_actions,
            "additional_investigation": r.additional_investigation,
            "generated_at": r.generated_at.isoformat(),
        }

    return {
        "id": inc.id,
        "tenant_id": inc.tenant_id,
        "incident_title": inc.incident_title,
        "description": inc.description,
        "severity": inc.severity,
        "status": inc.status,
        "probable_root_cause": inc.probable_root_cause,
        "confidence": inc.confidence,
        "affected_sources": inc.affected_sources,
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
        "created_at": inc.created_at.isoformat(),
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "supporting_anomalies": anomalies_data,
        "cleaned_logs": cleaned_logs,
        "recommendation": rec_data,
    }


@router.patch("/{incident_id}", summary="Update incident status (open, acknowledged, investigating, resolved)")
def update_incident_status(
    incident_id: str,
    payload: UpdateIncidentStatusRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(AIOpsIncident)
        .filter(AIOpsIncident.id == incident_id, AIOpsIncident.tenant_id == user.tenant_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    valid_statuses = ["open", "acknowledged", "investigating", "resolved"]
    if payload.status.lower() not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {valid_statuses}")

    inc.status = payload.status.lower()
    inc.updated_at = get_utc_now()
    if inc.status == "resolved":
        inc.resolved_at = get_utc_now()
    else:
        inc.resolved_at = None

    db.commit()
    return {"message": f"Incident {incident_id} status updated to '{inc.status}'.", "status": inc.status}


@router.get("/{incident_id}/timeline", summary="Chronological timeline of incident progression")
def get_incident_timeline(
    incident_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = (
        db.query(AIOpsIncident)
        .filter(AIOpsIncident.id == incident_id, AIOpsIncident.tenant_id == user.tenant_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    linked_events = (
        db.query(AIOpsIncidentEvent, AIOpsAnomaly)
        .join(AIOpsAnomaly, AIOpsIncidentEvent.anomaly_id == AIOpsAnomaly.id)
        .filter(AIOpsIncidentEvent.incident_id == inc.id)
        .order_by(AIOpsAnomaly.detected_at.asc())
        .all()
    )

    timeline = [
        {
            "timestamp": a.detected_at.isoformat(),
            "event_type": "anomaly_detected",
            "metric": a.metric_name,
            "observed_value": a.observed_value,
            "expected_value": a.expected_value,
            "severity": a.severity,
            "role": ie.relationship_type,
            "detail": f"{a.metric_name} deviated to {a.observed_value} ({a.detection_method})",
        }
        for ie, a in linked_events
    ]

    return {
        "incident_id": inc.id,
        "incident_title": inc.incident_title,
        "timeline_events_count": len(timeline),
        "timeline": timeline,
    }


@router.get("/{incident_id}/recommendations", summary="Get AI recommendations for incident")
def get_recommendations(
    incident_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rec = (
        db.query(AIOpsRecommendation)
        .filter(AIOpsRecommendation.incident_id == incident_id, AIOpsRecommendation.tenant_id == user.tenant_id)
        .first()
    )
    if not rec:
        # Generate on the fly if not yet present
        rec = generate_and_persist_recommendation(db, incident_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Incident not found.")

    return {
        "incident_id": rec.incident_id,
        "summary": rec.summary,
        "what_happened": rec.what_happened,
        "probable_root_cause": rec.probable_root_cause,
        "confidence": rec.confidence,
        "supporting_evidence": rec.supporting_evidence,
        "recommended_actions": rec.recommended_actions,
        "additional_investigation": rec.additional_investigation,
        "generated_at": rec.generated_at.isoformat(),
    }


@router.post("/{incident_id}/recommendations/regenerate", summary="Regenerate AI explanation & advice")
def regenerate_recommendations(
    incident_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rec = generate_and_persist_recommendation(db, incident_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return {"message": "AI recommendations regenerated successfully.", "summary": rec.summary}
