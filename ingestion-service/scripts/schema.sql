-- ====================================================================
-- PRIVIS AIOps OBSERVABILITY PLATFORM
-- Ingestion Pipeline Service — PostgreSQL Schema
-- ====================================================================

-- 1. Tenants Table
CREATE TABLE IF NOT EXISTS tenants (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    region VARCHAR(50) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

-- 2. Users Table (One email = One Tenant)
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(100),
    tenant_id VARCHAR(36) NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS ix_users_email ON users(email);
CREATE INDEX IF NOT EXISTS ix_users_tenant_id ON users(tenant_id);

-- 3. Collectors Table
CREATE TABLE IF NOT EXISTS collectors (
    id VARCHAR(36) PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    collector_name VARCHAR(100) NOT NULL,
    api_key_hash VARCHAR(128) NOT NULL,
    region VARCHAR(50) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'offline',
    last_seen TIMESTAMPTZ,
    version VARCHAR(30) NOT NULL DEFAULT '1.0.0',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS ix_collectors_tenant_id ON collectors(tenant_id);
CREATE INDEX IF NOT EXISTS ix_collectors_api_key_hash ON collectors(api_key_hash);

-- 3. Telemetry Sources Table
CREATE TABLE IF NOT EXISTS telemetry_sources (
    id VARCHAR(36) PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    collector_id VARCHAR(36) NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    source_id VARCHAR(100) NOT NULL,
    source_type VARCHAR(50) NOT NULL DEFAULT 'server',
    source_name VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_tenant_source_id UNIQUE (tenant_id, source_id)
);
CREATE INDEX IF NOT EXISTS ix_telemetry_sources_tenant_id ON telemetry_sources(tenant_id);
CREATE INDEX IF NOT EXISTS ix_telemetry_sources_collector_id ON telemetry_sources(collector_id);
CREATE INDEX IF NOT EXISTS ix_telemetry_sources_source_id ON telemetry_sources(source_id);

-- 4. Telemetry Events Table
CREATE TABLE IF NOT EXISTS telemetry_events (
    id BIGSERIAL PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    collector_id VARCHAR(36) NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    source_id VARCHAR(100) NOT NULL,
    payload_id VARCHAR(64) NOT NULL,
    schema_version VARCHAR(20) NOT NULL DEFAULT '1.0',
    event_time TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    source_timezone VARCHAR(50) NOT NULL DEFAULT 'UTC',
    metrics JSONB NOT NULL,
    health_state VARCHAR(20) NOT NULL,
    event_category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    alert_context VARCHAR(500),
    CONSTRAINT uq_tenant_payload_id UNIQUE (tenant_id, payload_id)
);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_tenant_id ON telemetry_events(tenant_id);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_collector_id ON telemetry_events(collector_id);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_source_id ON telemetry_events(source_id);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_payload_id ON telemetry_events(payload_id);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_event_time ON telemetry_events(event_time);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_event_category ON telemetry_events(event_category);
CREATE INDEX IF NOT EXISTS ix_telemetry_events_severity ON telemetry_events(severity);
CREATE INDEX IF NOT EXISTS ix_telemetry_tenant_event_time ON telemetry_events(tenant_id, event_time);

-- 5. Collector Heartbeats Table
CREATE TABLE IF NOT EXISTS collector_heartbeats (
    id BIGSERIAL PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    collector_id VARCHAR(36) NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    heartbeat_time TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    collector_cpu_usage DOUBLE PRECISION,
    collector_memory_usage DOUBLE PRECISION,
    collector_status VARCHAR(20) NOT NULL DEFAULT 'healthy'
);
CREATE INDEX IF NOT EXISTS ix_collector_heartbeats_tenant_id ON collector_heartbeats(tenant_id);
CREATE INDEX IF NOT EXISTS ix_collector_heartbeats_collector_id ON collector_heartbeats(collector_id);
CREATE INDEX IF NOT EXISTS ix_collector_heartbeats_heartbeat_time ON collector_heartbeats(heartbeat_time);

-- 6. Ingestion Audit Table (Egress Proof Panel)
CREATE TABLE IF NOT EXISTS ingestion_audit (
    id BIGSERIAL PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    collector_id VARCHAR(36) NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    payload_id VARCHAR(64) NOT NULL,
    decision VARCHAR(20) NOT NULL,
    reason TEXT,
    fields_transferred JSONB NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_ingestion_audit_tenant_id ON ingestion_audit(tenant_id);
CREATE INDEX IF NOT EXISTS ix_ingestion_audit_collector_id ON ingestion_audit(collector_id);
CREATE INDEX IF NOT EXISTS ix_ingestion_audit_payload_id ON ingestion_audit(payload_id);
CREATE INDEX IF NOT EXISTS ix_ingestion_audit_recorded_at ON ingestion_audit(recorded_at);
