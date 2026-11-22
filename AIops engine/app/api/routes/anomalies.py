"""API routes for querying detected anomalies."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc, func

from app.database.connection import get_db
from app.database.models_aiops import AIOpsAnomaly
from app.api.auth_dep import AuthenticatedUser, get_current_user

router = APIRouter(prefix="/api/v1/aiops/anomalies", tags=["Anomalies"])


@router.get("", summary="List tenant-scoped anomalies")
def list_anomalies(
    source_id: Optional[str] = Query(None, description="Filter by source ID"),
    metric_name: Optional[str] = Query(None, description="Filter by metric name"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    limit: int = Query(50, ge=1, le=500),
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieves anomalies detected for the user's tenant."""
    query = db.query(AIOpsAnomaly).filter(AIOpsAnomaly.tenant_id == user.tenant_id)
    if source_id and isinstance(source_id, str):
        query = query.filter(AIOpsAnomaly.source_id == source_id)
    if metric_name and isinstance(metric_name, str):
        query = query.filter(AIOpsAnomaly.metric_name == metric_name)
    if severity and isinstance(severity, str):
        query = query.filter(AIOpsAnomaly.severity == severity)

    limit_int = limit if isinstance(limit, int) else 50
    anomalies = query.order_by(desc(AIOpsAnomaly.detected_at)).limit(limit_int).all()

    return {
        "tenant_id": user.tenant_id,
        "count": len(anomalies),
        "anomalies": [
            {
                "id": a.id,
                "telemetry_event_id": a.telemetry_event_id,
                "source_id": a.source_id,
                "collector_id": a.collector_id,
                "metric_name": a.metric_name,
                "observed_value": a.observed_value,
                "expected_value": a.expected_value,
                "anomaly_score": a.anomaly_score,
                "severity": a.severity,
                "detection_method": a.detection_method,
                "supporting_features": a.supporting_features,
                "detected_at": a.detected_at.isoformat(),
            }
            for a in anomalies
        ],
    }


@router.get("/summary", summary="Aggregated anomaly counts by severity & metric")
def get_anomaly_summary(
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns anomaly breakdown statistics for the tenant."""
    sev_counts = (
        db.query(AIOpsAnomaly.severity, func.count(AIOpsAnomaly.id))
        .filter(AIOpsAnomaly.tenant_id == user.tenant_id)
        .group_by(AIOpsAnomaly.severity)
        .all()
    )

    metric_counts = (
        db.query(AIOpsAnomaly.metric_name, func.count(AIOpsAnomaly.id))
        .filter(AIOpsAnomaly.tenant_id == user.tenant_id)
        .group_by(AIOpsAnomaly.metric_name)
        .order_by(desc(func.count(AIOpsAnomaly.id)))
        .limit(10)
        .all()
    )

    total = db.query(AIOpsAnomaly).filter(AIOpsAnomaly.tenant_id == user.tenant_id).count()

    return {
        "tenant_id": user.tenant_id,
        "total_anomalies": total,
        "by_severity": {s: count for s, count in sev_counts},
        "top_anomalous_metrics": {m: count for m, count in metric_counts},
    }


@router.get("/{anomaly_id}", summary="Get anomaly details")
def get_anomaly(
    anomaly_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    a = (
        db.query(AIOpsAnomaly)
        .filter(AIOpsAnomaly.id == anomaly_id, AIOpsAnomaly.tenant_id == user.tenant_id)
        .first()
    )
    if not a:
        raise HTTPException(status_code=404, detail="Anomaly not found in your tenant scope.")

    return {
        "id": a.id,
        "tenant_id": a.tenant_id,
        "telemetry_event_id": a.telemetry_event_id,
        "source_id": a.source_id,
        "collector_id": a.collector_id,
        "metric_name": a.metric_name,
        "observed_value": a.observed_value,
        "expected_value": a.expected_value,
        "baseline_median": a.baseline_median,
        "baseline_mad": a.baseline_mad,
        "anomaly_score": a.anomaly_score,
        "severity": a.severity,
        "detection_method": a.detection_method,
        "supporting_features": a.supporting_features,
        "detected_at": a.detected_at.isoformat(),
        "created_at": a.created_at.isoformat(),
    }
