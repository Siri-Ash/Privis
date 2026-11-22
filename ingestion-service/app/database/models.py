"""SQLAlchemy Database Models for AIOps Observability Ingestion Service."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

# Use native JSONB on PostgreSQL, standard JSON elsewhere
JSON_TYPE = JSON().with_variant(JSONB, "postgresql")


def generate_uuid() -> str:
    return str(uuid.uuid4())


def get_utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Tenant(Base):
    """Represents a customer organization (e.g. Flipkart, Amazon)."""

    __tablename__ = "tenants"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    name = Column(String(100), nullable=False, unique=True)
    region = Column(String(50), nullable=False)  # SaaS data-residency region
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    user = relationship("User", back_populates="tenant", uselist=False, cascade="all, delete-orphan")
    collectors = relationship("Collector", back_populates="tenant", cascade="all, delete-orphan")
    telemetry_events = relationship("TelemetryEvent", back_populates="tenant", cascade="all, delete-orphan")
    sources = relationship("TelemetrySource", back_populates="tenant", cascade="all, delete-orphan")
    heartbeats = relationship("CollectorHeartbeat", back_populates="tenant", cascade="all, delete-orphan")
    audit_logs = relationship("IngestionAudit", back_populates="tenant", cascade="all, delete-orphan")


class User(Base):
    """Represents a human user/admin. Exactly one email per tenant."""

    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    email = Column(String(150), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    full_name = Column(String(100), nullable=True)
    # Strict 1-to-1: One email -> One Tenant
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    tenant = relationship("Tenant", back_populates="user")


class Collector(Base):
    """Represents an approved Local Collector running in a customer's infrastructure."""

    __tablename__ = "collectors"

    id = Column(String(64), primary_key=True, default=generate_uuid)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_name = Column(String(100), nullable=False)
    api_key_hash = Column(String(128), nullable=False, index=True)
    region = Column(String(50), nullable=False)  # Physical deployment location
    status = Column(String(20), default="offline", nullable=False)  # online, offline
    last_seen = Column(DateTime(timezone=True), nullable=True)
    version = Column(String(30), default="1.0.0", nullable=False)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    tenant = relationship("Tenant", back_populates="collectors")
    telemetry_events = relationship("TelemetryEvent", back_populates="collector")
    sources = relationship("TelemetrySource", back_populates="collector")
    heartbeats = relationship("CollectorHeartbeat", back_populates="collector")
    audit_logs = relationship("IngestionAudit", back_populates="collector")


class TelemetrySource(Base):
    """Represents a monitored entity (server, app, network device) reported by a collector."""

    __tablename__ = "telemetry_sources"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)  # Pseudonymous ID (e.g. server-01)
    source_type = Column(String(50), default="server", nullable=False)
    source_name = Column(String(100), nullable=True)
    created_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    tenant = relationship("Tenant", back_populates="sources")
    collector = relationship("Collector", back_populates="sources")

    __table_args__ = (
        UniqueConstraint("tenant_id", "source_id", name="uq_tenant_source_id"),
    )


class TelemetryEvent(Base):
    """Stores approved, privacy-compliant telemetry metadata sent by Local Collectors."""

    __tablename__ = "telemetry_events"

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)
    payload_id = Column(String(64), nullable=False, index=True)
    schema_version = Column(String(20), default="1.0", nullable=False)  # JSON contract schema version
    event_time = Column(DateTime(timezone=True), nullable=False, index=True)  # Source event time in UTC
    received_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False)
    source_timezone = Column(String(50), default="UTC", nullable=False)
    metrics = Column(JSON_TYPE, nullable=False)  # Approved numerical metrics only
    health_state = Column(String(20), nullable=False)  # Excellent, Good, Fair, Poor
    event_category = Column(String(50), nullable=False, index=True)  # infrastructure, network, application, security
    severity = Column(String(20), nullable=False, index=True)  # low, medium, high, critical
    alert_context = Column(String(500), nullable=True)

    # Relationships
    tenant = relationship("Tenant", back_populates="telemetry_events")
    collector = relationship("Collector", back_populates="telemetry_events")

    # Critical idempotency constraint: same payload_id from same tenant is rejected as duplicate
    __table_args__ = (
        UniqueConstraint("tenant_id", "payload_id", name="uq_tenant_payload_id"),
        Index("ix_telemetry_tenant_event_time", "tenant_id", "event_time"),
    )


class CollectorHeartbeat(Base):
    """Tracks collector health, connectivity, and resource usage."""

    __tablename__ = "collector_heartbeats"

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    heartbeat_time = Column(DateTime(timezone=True), default=get_utc_now, nullable=False, index=True)
    collector_cpu_usage = Column(Float, nullable=True)
    collector_memory_usage = Column(Float, nullable=True)
    collector_status = Column(String(20), default="healthy", nullable=False)  # healthy, degraded, unhealthy

    # Relationships
    tenant = relationship("Tenant", back_populates="heartbeats")
    collector = relationship("Collector", back_populates="heartbeats")


class IngestionAudit(Base):
    """Audit log supporting the Egress Proof Panel (records every accepted/rejected/duplicate decision)."""

    __tablename__ = "ingestion_audit"

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    payload_id = Column(String(64), nullable=False, index=True)
    decision = Column(String(20), nullable=False)  # accepted, rejected, duplicate
    reason = Column(Text, nullable=True)
    fields_transferred = Column(JSON_TYPE, nullable=False)  # Allowlisted fields transmitted
    recorded_at = Column(DateTime(timezone=True), default=get_utc_now, nullable=False, index=True)

    # Relationships
    tenant = relationship("Tenant", back_populates="audit_logs")
    collector = relationship("Collector", back_populates="audit_logs")
