"""Pydantic schemas for versioned telemetry payloads, core hardware metrics checklist, and encrypted logs."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union
import uuid
from pydantic import BaseModel, ConfigDict, Field, field_validator


class HealthStateEnum(str, Enum):
    EXCELLENT = "Excellent"
    GOOD = "Good"
    FAIR = "Fair"
    POOR = "Poor"


class EventCategoryEnum(str, Enum):
    INFRASTRUCTURE = "infrastructure"
    NETWORK = "network"
    APPLICATION = "application"
    SECURITY = "security"


class SeverityEnum(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CollectorStatusEnum(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


# Explicit disallowed / sensitive keys that trigger immediate security rejection in cleartext
SENSITIVE_FIELD_PATTERNS = {
    "password", "secret", "token", "credential", "auth_token", "api_key",
    "private_key", "raw_log", "raw_logs", "payload_body", "stack_trace"
}


# ============================================================================
# CORE HARDWARE & SYSTEM METRICS MODELS (PHASE 1 & PHASE 2 CHECKLIST)
# ============================================================================

class CPUMetrics(BaseModel):
    """CPU: Overall usage, per-core usage, frequency, core count, temperature."""
    overall_usage: float = Field(..., ge=0.0, le=100.0, description="Overall CPU usage %")
    per_core_usage: Optional[List[float]] = Field(None, description="Per-core usage %")
    frequency_mhz: Optional[float] = Field(None, description="Current CPU frequency in MHz")
    core_count: Optional[int] = Field(None, description="Logical/Physical CPU cores")
    temperature: Optional[float] = Field(None, description="CPU temperature in Celsius")


class RAMMetrics(BaseModel):
    """RAM: Total, used, available, usage %, cached memory, swap usage."""
    total_mb: float = Field(..., ge=0.0)
    used_mb: float = Field(..., ge=0.0)
    available_mb: float = Field(..., ge=0.0)
    usage_percent: float = Field(..., ge=0.0, le=100.0)
    cached_mb: Optional[float] = Field(None, ge=0.0)
    swap_used_mb: Optional[float] = Field(None, ge=0.0)


class DiskMetrics(BaseModel):
    """Disk: Drive name, total, used, free space, usage %, read/write speed."""
    drive_name: str = Field(..., description="e.g. C: or /dev/sda1")
    total_gb: float = Field(..., ge=0.0)
    used_gb: float = Field(..., ge=0.0)
    free_gb: float = Field(..., ge=0.0)
    usage_percent: float = Field(..., ge=0.0, le=100.0)
    read_speed_mbps: Optional[float] = Field(None, ge=0.0)
    write_speed_mbps: Optional[float] = Field(None, ge=0.0)


class NetworkMetrics(BaseModel):
    """Network: Interface, IP address, download speed, upload speed, total sent/received."""
    interface: str = Field(..., description="e.g. eth0, wlan0")
    ip_address: Optional[str] = Field(None)
    download_speed_kbps: Optional[float] = Field(None, ge=0.0)
    upload_speed_kbps: Optional[float] = Field(None, ge=0.0)
    total_sent_mb: Optional[float] = Field(None, ge=0.0)
    total_received_mb: Optional[float] = Field(None, ge=0.0)


class GPUMetrics(BaseModel):
    """GPU: GPU name, utilization, VRAM total/used/free, temperature, power consumption."""
    gpu_name: str
    utilization_percent: Optional[float] = Field(None, ge=0.0, le=100.0)
    vram_total_mb: Optional[float] = Field(None, ge=0.0)
    vram_used_mb: Optional[float] = Field(None, ge=0.0)
    temperature: Optional[float] = Field(None)
    power_consumption_watts: Optional[float] = Field(None, ge=0.0)


class ProcessMetrics(BaseModel):
    """Processes: Top 10 processes by CPU and RAM, PID, name, CPU %, memory usage."""
    pid: int
    name: str
    cpu_percent: float = Field(..., ge=0.0)
    memory_mb: float = Field(..., ge=0.0)


class SystemMetrics(BaseModel):
    """System: OS, OS version, hostname, architecture, uptime."""
    os: str = Field(..., description="e.g. Windows, Linux, Darwin")
    os_version: Optional[str] = None
    hostname: Optional[str] = None
    architecture: Optional[str] = None
    uptime_seconds: Optional[float] = None


class BatteryMetrics(BaseModel):
    """Battery: Battery percentage, charging status, battery health."""
    battery_percentage: Optional[float] = Field(None, ge=0.0, le=100.0)
    charging_status: Optional[str] = Field(None, description="charging, discharging, full")
    battery_health: Optional[str] = None


class ThermalMetrics(BaseModel):
    """Thermals: CPU, GPU and disk temperatures."""
    cpu_temp: Optional[float] = None
    gpu_temp: Optional[float] = None
    disk_temp: Optional[float] = None


# ============================================================================
# ENCRYPTED & SANITIZED LOGS BUNDLE (ZERO-KNOWLEDGE PRIVACY)
# ============================================================================

class LogBundle(BaseModel):
    """Log payload. Either client-side encrypted (AES-256-GCM) or redacted metadata."""
    mode: str = Field(..., description="'client_encrypted' or 'redacted_metadata'")
    algorithm: Optional[str] = Field("AES-256-GCM", description="Cipher used if encrypted")
    key_id: Optional[str] = Field(None, description="Customer-held key identifier")
    nonce_iv: Optional[str] = Field(None, description="Base64 encoded 12-byte initialization vector")
    ciphertext: Optional[str] = Field(None, description="Base64 encoded encrypted logs")
    summary: Optional[str] = Field(None, description="Sanitized summary (e.g. '3 error events')")
    redacted_events: Optional[List[Dict[str, Any]]] = Field(None, description="Sanitized/tokenized log templates")


class CoreMetricsChecklist(BaseModel):
    """Container for Phase 1 & Phase 2 hardware, system, and process metrics."""
    cpu: CPUMetrics
    ram: RAMMetrics
    disks: Optional[List[DiskMetrics]] = None
    network: Optional[List[NetworkMetrics]] = None
    gpu: Optional[List[GPUMetrics]] = None
    processes: Optional[List[ProcessMetrics]] = None
    system: Optional[SystemMetrics] = None
    battery: Optional[BatteryMetrics] = None
    thermals: Optional[ThermalMetrics] = None


# ============================================================================
# CONTRACT VERSION 1.0 (FLAT DICTIONARY)
# ============================================================================

class TelemetryPayloadV1(BaseModel):
    """Contract Version 1.0: Flat numerical metrics."""
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    payload_id: str = Field(..., min_length=4, max_length=64)
    collector_id: str = Field(..., min_length=1, max_length=64)
    event_time: datetime
    source_timezone: str = Field(default="UTC", max_length=50)
    source_id: str = Field(..., min_length=1, max_length=100)
    metrics: Dict[str, float]
    health_state: HealthStateEnum
    event_category: EventCategoryEnum
    severity: SeverityEnum
    alert_context: Optional[str] = Field(None, max_length=500)

    @field_validator("event_time", mode="before")
    @classmethod
    def ensure_utc(cls, v: Any) -> datetime:
        if isinstance(v, str):
            dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        elif isinstance(v, datetime):
            dt = v
        else:
            raise ValueError("Invalid datetime format")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt


# ============================================================================
# CONTRACT VERSION 2.0 (CORE METRICS CHECKLIST + ENCRYPTED LOGS)
# ============================================================================

class TelemetryPayloadV2(BaseModel):
    """Contract Version 2.0: Deep hardware checklist + Client-Side Encrypted Logs."""
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="2.0")
    payload_id: str = Field(..., min_length=4, max_length=64)
    collector_id: str = Field(..., min_length=1, max_length=64)
    event_time: datetime
    source_timezone: str = Field(default="UTC", max_length=50)
    source_id: str = Field(..., min_length=1, max_length=100)
    metrics: CoreMetricsChecklist
    logs: Optional[LogBundle] = None  # Client-side encrypted or redacted
    health_state: HealthStateEnum
    event_category: EventCategoryEnum
    severity: SeverityEnum
    alert_context: Optional[str] = Field(None, max_length=500)

    @field_validator("event_time", mode="before")
    @classmethod
    def ensure_utc(cls, v: Any) -> datetime:
        if isinstance(v, str):
            dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        elif isinstance(v, datetime):
            dt = v
        else:
            raise ValueError("Invalid datetime format")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt


class CollectorHeartbeatPayload(BaseModel):
    """Periodic collector heartbeat."""
    model_config = ConfigDict(extra="forbid")

    collector_id: str = Field(..., min_length=1, max_length=64)
    collector_cpu_usage: Optional[float] = Field(None, ge=0.0, le=100.0)
    collector_memory_usage: Optional[float] = Field(None, ge=0.0, le=100.0)
    collector_status: CollectorStatusEnum = Field(default=CollectorStatusEnum.HEALTHY)
    timestamp: Optional[datetime] = None


class IngestionResponse(BaseModel):
    """Standard HTTP acknowledgment returned to the Local Collector."""
    status: str = Field(..., description="accepted, duplicate, or rejected")
    payload_id: str
    received_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    message: Optional[str] = None
