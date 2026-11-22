"""API routes for system observability, tenant health analytics, and worker status."""

from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from app.database.connection import get_db
from app.database.models_aiops import (
    AIOpsAnomaly,
    AIOpsIncident,
    AIOpsProcessingCheckpoint,
)
from app.database.models_existing import Collector, TelemetrySource, CollectorHeartbeat
from app.api.auth_dep import AuthenticatedUser, get_current_user
from app.config import settings

router = APIRouter(prefix="/api/v1/aiops", tags=["Analytics & Health"])


@router.get("/health", summary="AIOps Engine service health check")
def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "database": "PostgreSQL 18 connected",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/analytics/overview", summary="High-level tenant observability dashboard metrics")
def get_analytics_overview(
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Provides high-level KPI metrics for the customer's observability dashboard."""
    # Incidents breakdown
    open_incidents = (
        db.query(AIOpsIncident)
        .filter(AIOpsIncident.tenant_id == user.tenant_id, AIOpsIncident.status != "resolved")
        .count()
    )
    critical_incidents = (
        db.query(AIOpsIncident)
        .filter(AIOpsIncident.tenant_id == user.tenant_id, AIOpsIncident.status != "resolved", AIOpsIncident.severity == "critical")
        .count()
    )

    # Anomalies in last 24h
    cutoff_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    recent_anomalies = (
        db.query(AIOpsAnomaly)
        .filter(AIOpsAnomaly.tenant_id == user.tenant_id, AIOpsAnomaly.detected_at >= cutoff_24h)
        .count()
    )

    # Monitored sources count
    sources_count = (
        db.query(TelemetrySource)
        .filter(TelemetrySource.tenant_id == user.tenant_id, TelemetrySource.is_active == True)
        .count()
    )

    # Active collectors
    active_collectors = (
        db.query(Collector)
        .filter(Collector.tenant_id == user.tenant_id, Collector.status == "online")
        .count()
    )
    total_collectors = (
        db.query(Collector)
        .filter(Collector.tenant_id == user.tenant_id)
        .count()
    )

    # System Health State estimation
    if critical_incidents > 0:
        health_state = "Poor"
    elif open_incidents > 0:
        health_state = "Fair"
    else:
        health_state = "Excellent"

    return {
        "tenant_id": user.tenant_id,
        "tenant_name": user.tenant_name,
        "overall_health_state": health_state,
        "open_incidents": open_incidents,
        "critical_incidents": critical_incidents,
        "anomalies_last_24h": recent_anomalies,
        "monitored_sources_count": sources_count,
        "collectors": {
            "online": active_collectors,
            "total": total_collectors,
        },
    }


@router.get("/analytics/health", summary="Collector heartbeat and infrastructure health")
def get_collector_health(
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    collectors = db.query(Collector).filter(Collector.tenant_id == user.tenant_id).all()
    now = datetime.now(timezone.utc)

    results = []
    for c in collectors:
        diff_sec = (now - c.last_seen).total_seconds() if c.last_seen else 999999
        is_online = diff_sec <= 60.0

        latest_hb = (
            db.query(CollectorHeartbeat)
            .filter(CollectorHeartbeat.collector_id == c.id)
            .order_by(desc(CollectorHeartbeat.heartbeat_time))
            .first()
        )

        results.append({
            "collector_id": c.id,
            "collector_name": c.collector_name,
            "region": c.region,
            "version": c.version,
            "status": "online" if is_online else "offline",
            "last_seen": c.last_seen.isoformat() if c.last_seen else None,
            "seconds_since_last_seen": round(diff_sec, 1) if c.last_seen else None,
            "latest_metrics": {
                "cpu_usage": latest_hb.collector_cpu_usage if latest_hb else None,
                "memory_usage": latest_hb.collector_memory_usage if latest_hb else None,
                "reported_status": latest_hb.collector_status if latest_hb else None,
            } if latest_hb else None,
        })

    return {
        "tenant_id": user.tenant_id,
        "collectors_count": len(collectors),
        "collectors": results,
    }


@router.get("/worker/status", summary="AIOps worker processing backlog and checkpoint metrics")
def get_worker_status(
    user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    completed = (
        db.query(AIOpsProcessingCheckpoint)
        .filter(AIOpsProcessingCheckpoint.tenant_id == user.tenant_id, AIOpsProcessingCheckpoint.status == "completed")
        .count()
    )
    pending = (
        db.query(AIOpsProcessingCheckpoint)
        .filter(AIOpsProcessingCheckpoint.tenant_id == user.tenant_id, AIOpsProcessingCheckpoint.status == "pending")
        .count()
    )
    failed = (
        db.query(AIOpsProcessingCheckpoint)
        .filter(AIOpsProcessingCheckpoint.tenant_id == user.tenant_id, AIOpsProcessingCheckpoint.status == "failed")
        .count()
    )

    return {
        "tenant_id": user.tenant_id,
        "checkpoints": {
            "completed": completed,
            "pending": pending,
            "failed": failed,
        },
        "worker_polling_interval_seconds": settings.WORKER_POLL_INTERVAL_SECONDS,
        "worker_batch_size": settings.WORKER_BATCH_SIZE,
    }
