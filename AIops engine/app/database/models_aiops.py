"""SQLAlchemy database models for the Privis AIOps Engine."""

import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from app.database.models_existing import Base, Tenant, User, Collector, TelemetrySource, TelemetryEvent, CollectorHeartbeat

BaseAIOps = Base


def generate_uuid() -> str:
    return str(uuid.uuid4())


def get_utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AIOpsProcessingCheckpoint(BaseAIOps):
    """Tracks incremental processing status of each telemetry event."""
    __tablename__ = "aiops_processing_checkpoints"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    telemetry_event_id = Column(BigInteger, ForeignKey("telemetry_events.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(20), default="pending", nullable=False, index=True)  # pending, processing, completed, failed
    attempt_count = Column(Integer, default=0, nullable=False)
    last_attempt_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)

    __table_args__ = (
        Index("ix_aiops_checkpoints_status_tenant", "status", "tenant_id"),
    )


class AIOpsAnomaly(BaseAIOps):
    """Stores individual metric anomaly detections with full statistical evidence."""
    __tablename__ = "aiops_anomalies"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    telemetry_event_id = Column(BigInteger, ForeignKey("telemetry_events.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)
    metric_name = Column(String(100), nullable=False, index=True)
    observed_value = Column(Float, nullable=False)
    expected_value = Column(Float, nullable=True)
    baseline_median = Column(Float, nullable=True)
    baseline_mad = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # info, low, medium, high, critical
    detection_method = Column(String(50), nullable=False)  # robust_zscore, ewma, isolation_forest
    supporting_features = Column(JSONB, nullable=True)
    detected_at = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)

    __table_args__ = (
        Index("ix_aiops_anomalies_tenant_time", "tenant_id", "detected_at"),
        Index("ix_aiops_anomalies_source_metric", "tenant_id", "source_id", "metric_name"),
    )


class AIOpsIncident(BaseAIOps):
    """Consolidated operational incidents formed from correlated anomalies."""
    __tablename__ = "aiops_incidents"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False, index=True)  # low, medium, high, critical
    status = Column(String(20), default="open", nullable=False, index=True)  # open, acknowledged, investigating, resolved
    probable_root_cause = Column(Text, nullable=True)
    confidence = Column(String(20), default="medium", nullable=True)  # low, medium, high
    affected_sources = Column(JSONB, nullable=False)  # list of source strings
    first_seen = Column(DateTime(timezone=True), nullable=False, index=True)
    last_seen = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    events = relationship("AIOpsIncidentEvent", back_populates="incident", cascade="all, delete-orphan")
    recommendation = relationship("AIOpsRecommendation", back_populates="incident", uselist=False, cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_aiops_incidents_tenant_status", "tenant_id", "status", "severity"),
    )


class AIOpsIncidentEvent(BaseAIOps):
    """Traceability junction mapping incidents to underlying anomalies and raw telemetry."""
    __tablename__ = "aiops_incident_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id = Column(String(36), ForeignKey("aiops_incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    anomaly_id = Column(String(36), ForeignKey("aiops_anomalies.id", ondelete="CASCADE"), nullable=False, index=True)
    telemetry_event_id = Column(BigInteger, ForeignKey("telemetry_events.id", ondelete="CASCADE"), nullable=False, index=True)
    relationship_type = Column(String(50), default="contributing_factor", nullable=False)  # root_cause, contributing_factor, symptom
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)

    incident = relationship("AIOpsIncident", back_populates="events")


class AIOpsRecommendation(BaseAIOps):
    """AI/LLM-generated incident explanations and actionable root-cause guidance."""
    __tablename__ = "aiops_recommendations"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id = Column(String(36), ForeignKey("aiops_incidents.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    model_name = Column(String(100), nullable=False)
    summary = Column(Text, nullable=False)
    what_happened = Column(Text, nullable=False)
    probable_root_cause = Column(Text, nullable=False)
    confidence = Column(String(20), default="medium", nullable=False)
    supporting_evidence = Column(JSONB, nullable=False)  # list of string evidence
    recommended_actions = Column(JSONB, nullable=False)  # list of action steps
    additional_investigation = Column(JSONB, nullable=False)  # list of deeper checks
    generation_status = Column(String(20), default="completed", nullable=False)  # pending, completed, failed
    generated_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)

    incident = relationship("AIOpsIncident", back_populates="recommendation")


class AIOpsModelMetadata(BaseAIOps):
    """Tracks baseline stats and fitted detector parameters per (tenant, source, metric)."""
    __tablename__ = "aiops_model_metadata"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)
    metric_name = Column(String(100), nullable=False, index=True)
    model_type = Column(String(50), nullable=False)  # robust_zscore, ewma, isolation_forest
    parameters = Column(JSONB, nullable=False)
    sample_count = Column(Integer, default=0, nullable=False)
    window_start = Column(DateTime(timezone=True), nullable=False)
    window_end = Column(DateTime(timezone=True), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)

    __table_args__ = (
        Index("ix_aiops_model_meta", "tenant_id", "source_id", "metric_name", "is_active"),
    )
