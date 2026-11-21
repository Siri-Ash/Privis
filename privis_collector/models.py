from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, field_validator

Health = Literal["Excellent", "Good", "Fair", "Poor"]
Severity = Literal["low", "medium", "high", "critical"]
EventCategory = Literal["infrastructure", "network", "application", "security"]

class TelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payload_id: UUID
    source_id: str | None = Field(default=None, max_length=100)
    event_time: datetime
    source_timezone: str | None = Field(default=None, max_length=50)
    metrics: dict[str, Any]
    health_state: Health | None = None
    event_category: EventCategory
    severity: Severity | None = None
    alert_context: str | None = None
    schema_version: str = "2.0"
    collector_id: str | None = None
    logs: dict[str, Any] | None = None

    @field_validator("event_time")
    @classmethod
    def timestamp_must_have_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("event_time must include timezone; use UTC Z timestamps")
        return value.astimezone(timezone.utc)

class TelemetryRequest(TelemetryEvent):
    """SaaS accepts exactly one telemetry event object per HTTP request."""
    pass

class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    collector_id: str = Field(min_length=1, max_length=128)
    collector_status: Literal["healthy", "degraded", "unhealthy"]
    collector_cpu_usage: float | None = Field(default=None, ge=0, le=100)
    collector_memory_usage: float | None = Field(default=None, ge=0, le=100)


class SourceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_id: str = Field(min_length=1, max_length=100)
    source_type: str = Field(min_length=1, max_length=50)
    source_name: str | None = Field(default=None, max_length=100)

class SourceRegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sources: list[SourceItem] = Field(min_length=1)
