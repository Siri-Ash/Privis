"""Core telemetry ingestion processing: validation, deduplication, audit, and storage."""

from datetime import datetime, timezone
from typing import Any, Dict, Tuple
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from pydantic import ValidationError

from app.authentication.auth import AuthenticatedCollector
from app.database.models import Collector, TelemetryEvent, TelemetrySource, IngestionAudit
from app.schemas.telemetry import (
    TelemetryPayloadV1,
    TelemetryPayloadV2,
    IngestionResponse,
    SENSITIVE_FIELD_PATTERNS,
)


def normalize_payload(raw_data: Dict[str, Any], auth: AuthenticatedCollector) -> Dict[str, Any]:
    """Helper that cleans and normalizes user payloads while maintaining strict validation.
    
    1. Rejects sensitive/unapproved keys immediately (security).
    2. Auto-fills collector_id from authenticated credentials if omitted.
    3. Adapts aliases (e.g. source_hostname -> source_id, checklist -> metrics).
    """
    # 1. Immediate rejection of forbidden sensitive keys anywhere in root
    for key in raw_data.keys():
        if key in SENSITIVE_FIELD_PATTERNS:
            raise ValidationError.from_exception_data(
                title="SensitiveFieldSecurityError",
                line_errors=[{
                    "type": "extra_forbidden",
                    "loc": (key,),
                    "msg": f"Disallowed sensitive field '{key}' detected in payload root.",
                    "input": key,
                }]
            )

    data = dict(raw_data)

    # Auto-fill collector_id from machine auth if omitted
    if "collector_id" not in data or not data["collector_id"]:
        data["collector_id"] = auth.collector_id

    # Auto-fill event_time if omitted
    if "event_time" not in data:
        data["event_time"] = datetime.now(timezone.utc)

    # Alias source_hostname -> source_id
    if "source_id" not in data and "source_hostname" in data:
        data["source_id"] = data.pop("source_hostname")
    elif "source_id" not in data:
        data["source_id"] = "server-01"

    # Normalize health_state
    if "health_state" not in data:
        data["health_state"] = "Good"

    # Normalize event_category
    category_map = {
        "hardware_metrics": "infrastructure",
        "performance": "infrastructure",
        "capacity": "infrastructure",
        "alert": "infrastructure",
    }
    raw_cat = str(data.get("event_category", "infrastructure")).lower()
    data["event_category"] = category_map.get(raw_cat, raw_cat)

    # Normalize severity
    severity_map = {
        "info": "low",
        "warn": "medium",
        "warning": "medium",
        "error": "high",
        "crit": "critical",
    }
    raw_sev = str(data.get("severity", "low")).lower()
    data["severity"] = severity_map.get(raw_sev, raw_sev)

    # Detect V2 if 'checklist' is provided
    if "checklist" in data and "metrics" not in data:
        data["metrics"] = data.pop("checklist")
        data["schema_version"] = "2.0"

    # Normalize V2 metrics checklist if schema_version is 2.0
    if str(data.get("schema_version")) == "2.0" and isinstance(data.get("metrics"), dict):
        m = data["metrics"]

        # CPU
        if isinstance(m.get("cpu"), dict):
            c = m["cpu"]
            if "overall_usage_pct" in c:
                c["overall_usage"] = c.pop("overall_usage_pct")

        # RAM
        if isinstance(m.get("ram"), dict):
            r = m["ram"]
            if "total_gb" in r:
                tot_mb = float(r.pop("total_gb")) * 1024
                used_mb = float(r.pop("used_gb", 0)) * 1024
                r["total_mb"] = tot_mb
                r["used_mb"] = used_mb
                r["available_mb"] = float(r.pop("available_gb", max(0.0, tot_mb - used_mb)))
                r["usage_percent"] = float(r.pop("usage_pct", 0.0))
            if "swap_used_gb" in r:
                r["swap_used_mb"] = float(r.pop("swap_used_gb")) * 1024

        # Disks
        if isinstance(m.get("disk"), dict):
            d = m.pop("disk")
            if "usage_pct" in d: d["usage_percent"] = d.pop("usage_pct")
            if "read_mb_per_s" in d: d["read_speed_mbps"] = d.pop("read_mb_per_s")
            if "write_mb_per_s" in d: d["write_speed_mbps"] = d.pop("write_mb_per_s")
            m["disks"] = [d]
        elif isinstance(m.get("disks"), list):
            for d in m["disks"]:
                if isinstance(d, dict):
                    if "usage_pct" in d: d["usage_percent"] = d.pop("usage_pct")
                    if "read_mb_per_s" in d: d["read_speed_mbps"] = d.pop("read_mb_per_s")
                    if "write_mb_per_s" in d: d["write_speed_mbps"] = d.pop("write_mb_per_s")

        # Network
        if isinstance(m.get("network"), dict):
            n = m.pop("network")
            if "download_mbps" in n: n["download_speed_kbps"] = float(n.pop("download_mbps")) * 1024
            if "upload_mbps" in n: n["upload_speed_kbps"] = float(n.pop("upload_mbps")) * 1024
            m["network"] = [n]
        elif isinstance(m.get("network"), list):
            for n in m["network"]:
                if isinstance(n, dict):
                    if "download_mbps" in n: n["download_speed_kbps"] = float(n.pop("download_mbps")) * 1024
                    if "upload_mbps" in n: n["upload_speed_kbps"] = float(n.pop("upload_mbps")) * 1024

        # GPU
        if isinstance(m.get("gpu"), dict):
            g = m["gpu"]
            if "utilization_pct" in g: g["utilization_percent"] = g.pop("utilization_pct")
            if "vram_used_gb" in g: g["vram_used_mb"] = float(g.pop("vram_used_gb")) * 1024
            if "vram_total_gb" in g: g["vram_total_mb"] = float(g.pop("vram_total_gb")) * 1024
            m["gpu"] = [g]

        # Processes
        if isinstance(m.get("processes"), dict):
            procs = m["processes"].get("top_processes", [])
            for p in procs:
                if isinstance(p, dict) and "cpu_pct" in p:
                    p["cpu_percent"] = p.pop("cpu_pct")
            m["processes"] = procs

        # System
        if isinstance(m.get("system"), dict):
            s = m["system"]
            if "uptime_hours" in s:
                s["uptime_seconds"] = float(s.pop("uptime_hours")) * 3600

        # Battery
        if isinstance(m.get("battery"), dict):
            b = m["battery"]
            if "battery_pct" in b: b["battery_percentage"] = b.pop("battery_pct")
            if "is_charging" in b:
                b["charging_status"] = "charging" if b.pop("is_charging") else "discharging"

        # Thermals
        if isinstance(m.get("thermals"), dict):
            t = m["thermals"]
            if "cpu_temp_c" in t: t["cpu_temp"] = t.pop("cpu_temp_c")
            if "gpu_temp_c" in t: t["gpu_temp"] = t.pop("gpu_temp_c")
            if "disk_temp_c" in t: t["disk_temp"] = t.pop("disk_temp_c")
            t.pop("fan_speeds_rpm", None)

    return data


def process_telemetry_payload(
    raw_data: Dict[str, Any],
    auth: AuthenticatedCollector,
    db: Session,
) -> Tuple[IngestionResponse, int]:
    """Validates, deduplicates, stores telemetry, records audit, and returns ACK.

    Supports:
    - schema_version="1.0" (Flat numerical metrics)
    - schema_version="2.0" (Core Hardware Checklist + Encrypted Logs)

    Returns:
        (IngestionResponse, http_status_code)
    """
    now_utc = datetime.now(timezone.utc)
    payload_id = str(raw_data.get("payload_id", "unknown"))

    # 1. Versioned Schema Validation & Normalization
    try:
        data = normalize_payload(raw_data, auth)
        payload_id = str(data.get("payload_id", payload_id))
        schema_version = str(data.get("schema_version", "1.0"))

        if schema_version == "1.0":
            payload = TelemetryPayloadV1.model_validate(data)
            stored_metrics = payload.metrics
            approved_field_keys = list(payload.metrics.keys())
        elif schema_version == "2.0":
            payload = TelemetryPayloadV2.model_validate(data)
            # Serialize metrics and logs
            dumped = payload.model_dump(mode="json")
            stored_metrics = {
                "checklist": dumped["metrics"],
                "logs": dumped.get("logs"),
            }
            approved_field_keys = [
                k for k in ["cpu", "ram", "disks", "network", "gpu", "processes", "system", "battery", "thermals"]
                if dumped["metrics"].get(k) is not None
            ]
            if dumped.get("logs"):
                approved_field_keys.append(f"logs.{dumped['logs']['mode']}")
        else:
            return IngestionResponse(
                status="rejected",
                payload_id=payload_id,
                received_at=now_utc,
                message=f"Unsupported schema_version '{schema_version}'. Supported: ['1.0', '2.0']",
            ), 400

    except ValidationError as val_err:
        error_msg = "; ".join(f"{e['loc']}: {e['msg']}" for e in val_err.errors())
        # Record rejected decision in audit table
        audit = IngestionAudit(
            tenant_id=auth.tenant_id,
            collector_id=auth.collector_id,
            payload_id=payload_id,
            decision="rejected",
            reason=f"Validation failed: {error_msg}",
            fields_transferred={"error": error_msg},
            recorded_at=now_utc,
        )
        db.add(audit)
        db.commit()

        return IngestionResponse(
            status="rejected",
            payload_id=payload_id,
            received_at=now_utc,
            message=f"Payload validation failed: {error_msg}",
        ), 422

    except Exception as exc:
        return IngestionResponse(
            status="rejected",
            payload_id=payload_id,
            received_at=now_utc,
            message=f"Invalid payload format: {str(exc)}",
        ), 400

    # 2. Idempotency Check (Duplicate Prevention)
    existing_event = (
        db.query(TelemetryEvent)
        .filter(
            TelemetryEvent.tenant_id == auth.tenant_id,
            TelemetryEvent.payload_id == payload.payload_id,
        )
        .first()
    )

    if existing_event:
        # Record duplicate in audit log
        audit = IngestionAudit(
            tenant_id=auth.tenant_id,
            collector_id=auth.collector_id,
            payload_id=payload.payload_id,
            decision="duplicate",
            reason="Payload already ingested previously",
            fields_transferred={"status": "duplicate_skipped"},
            recorded_at=now_utc,
        )
        db.add(audit)
        # Update collector last seen
        auth.collector.last_seen = now_utc
        auth.collector.status = "online"
        db.commit()

        return IngestionResponse(
            status="duplicate",
            payload_id=payload.payload_id,
            received_at=now_utc,
            message="Payload previously ingested. Duplicate delivery acknowledged.",
        ), 200

    # 3. Source Discovery / Auto-Upsert
    source = (
        db.query(TelemetrySource)
        .filter(
            TelemetrySource.tenant_id == auth.tenant_id,
            TelemetrySource.source_id == payload.source_id,
        )
        .first()
    )
    if not source:
        source = TelemetrySource(
            tenant_id=auth.tenant_id,
            collector_id=auth.collector_id,
            source_id=payload.source_id,
            source_type=payload.event_category.value,
            source_name=f"Source {payload.source_id}",
        )
        db.add(source)

    # 4. Persistence of Approved Telemetry Event
    event = TelemetryEvent(
        tenant_id=auth.tenant_id,
        collector_id=auth.collector_id,
        source_id=payload.source_id,
        payload_id=payload.payload_id,
        schema_version=payload.schema_version,
        event_time=payload.event_time,
        received_at=now_utc,
        source_timezone=payload.source_timezone,
        metrics=stored_metrics,
        health_state=payload.health_state.value,
        event_category=payload.event_category.value,
        severity=payload.severity.value,
        alert_context=payload.alert_context,
    )
    db.add(event)

    # 5. Update Collector status & last_seen
    auth.collector.last_seen = now_utc
    auth.collector.status = "online"

    # 6. Record Egress Proof Audit
    approved_fields = [
        "schema_version",
        "payload_id",
        "collector_id",
        "event_time",
        "source_timezone",
        "source_id",
        "health_state",
        "event_category",
        "severity",
        "alert_context",
    ] + [f"metrics.{k}" for k in approved_field_keys]

    audit = IngestionAudit(
        tenant_id=auth.tenant_id,
        collector_id=auth.collector_id,
        payload_id=payload.payload_id,
        decision="accepted",
        reason="Approved metadata validated and committed",
        fields_transferred={"approved_fields": approved_fields},
        recorded_at=now_utc,
    )
    db.add(audit)

    # 7. Commit Transaction
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        # Handle race-condition duplicate
        return IngestionResponse(
            status="duplicate",
            payload_id=payload.payload_id,
            received_at=now_utc,
            message="Payload already exists (concurrency caught).",
        ), 200

    # 8. Post-Commit ACK
    return IngestionResponse(
        status="accepted",
        payload_id=payload.payload_id,
        received_at=now_utc,
        message="Telemetry metadata accepted and stored successfully.",
    ), 200
