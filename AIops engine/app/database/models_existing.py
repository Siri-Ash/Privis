"""Read-only SQLAlchemy models representing the existing 7 tables in PostgreSQL.

These models map directly to tables created by the Ingestion Pipeline Service.
DO NOT alter or drop these tables.
"""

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
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Tenant(Base):
    """Customer organization (e.g. Flipkart, Amazon)."""
    __tablename__ = "tenants"

    id = Column(String(36), primary_key=True)
    name = Column(String(100), nullable=False, unique=True)
    region = Column(String(50), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


class User(Base):
    """Human administrators (1 email = 1 tenant)."""
    __tablename__ = "users"

    id = Column(String(36), primary_key=True)
    email = Column(String(150), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    full_name = Column(String(100), nullable=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), unique=True, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


class Collector(Base):
    """Approved customer collectors."""
    __tablename__ = "collectors"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_name = Column(String(100), nullable=False)
    api_key_hash = Column(String(128), nullable=False, index=True)
    region = Column(String(50), nullable=False)
    status = Column(String(20), default="offline", nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    version = Column(String(30), default="1.0.0", nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


class TelemetrySource(Base):
    """Monitored servers/hosts discovered via collector."""
    __tablename__ = "telemetry_sources"

    id = Column(String(36), primary_key=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)
    source_type = Column(String(50), default="server", nullable=False)
    source_name = Column(String(100), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


class TelemetryEvent(Base):
    """PRIMARY SOURCE OF TRUTH: Telemetry stored by Ingestion Service."""
    __tablename__ = "telemetry_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(String(100), nullable=False, index=True)
    payload_id = Column(String(64), nullable=False, index=True)
    schema_version = Column(String(20), default="1.0", nullable=False)
    event_time = Column(DateTime(timezone=True), nullable=False, index=True)
    received_at = Column(DateTime(timezone=True), nullable=False)
    source_timezone = Column(String(50), default="UTC", nullable=False)
    metrics = Column(JSONB, nullable=False)
    health_state = Column(String(20), nullable=False)
    event_category = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    alert_context = Column(String(500), nullable=True)


class CollectorHeartbeat(Base):
    """Heartbeat history from collectors."""
    __tablename__ = "collector_heartbeats"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    heartbeat_time = Column(DateTime(timezone=True), nullable=False, index=True)
    collector_cpu_usage = Column(Float, nullable=True)
    collector_memory_usage = Column(Float, nullable=True)
    collector_status = Column(String(20), default="healthy", nullable=False)


class IngestionAudit(Base):
    """Audit logs of ingestion decisions."""
    __tablename__ = "ingestion_audit"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collector_id = Column(String(64), ForeignKey("collectors.id", ondelete="CASCADE"), nullable=False, index=True)
    payload_id = Column(String(64), nullable=False, index=True)
    decision = Column(String(20), nullable=False)
    reason = Column(Text, nullable=True)
    fields_transferred = Column(JSONB, nullable=False)
    recorded_at = Column(DateTime(timezone=True), nullable=False, index=True)
