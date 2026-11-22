"""Preprocessing and Normalization Module for Privis AIOps Engine.

Converts diverse telemetry formats (v1.0 flat dictionaries and v2.0 hardware checklists)
into a unified internal representation suitable for ML and statistical analysis.
"""

import math
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class NormalizedTelemetry(BaseModel):
    """Standardized internal representation of a telemetry event."""
    event_id: int
    tenant_id: str
    collector_id: str
    source_id: str
    event_time: datetime
    schema_version: str
    health_state: str
    event_category: str
    severity: str
    features: Dict[str, float] = Field(default_factory=dict)
    cleaned_logs: List[Dict[str, Any]] = Field(default_factory=list)
    encrypted_logs_present: bool = False


def extract_features_v1(metrics: Dict[str, Any]) -> Dict[str, float]:
    """Extracts numeric scalar features from v1.0 flat metric dict."""
    features = {}
    for k, v in metrics.items():
        if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v):
            features[k] = float(v)
    return features


def extract_features_v2(metrics: Dict[str, Any]) -> Dict[str, float]:
    """Extracts numeric scalar features from v2.0 hardware checklist."""
    features = {}
    checklist = metrics.get("checklist") or metrics

    # 1. CPU
    cpu = checklist.get("cpu")
    if isinstance(cpu, dict):
        if cpu.get("overall_usage") is not None:
            features["cpu_usage"] = float(cpu["overall_usage"])
        elif cpu.get("overall_usage_pct") is not None:
            features["cpu_usage"] = float(cpu["overall_usage_pct"])

        if cpu.get("temperature") is not None:
            features["cpu_temperature"] = float(cpu["temperature"])
        if cpu.get("frequency_mhz") is not None:
            features["cpu_frequency_mhz"] = float(cpu["frequency_mhz"])
        if cpu.get("core_count") is not None:
            features["cpu_core_count"] = float(cpu["core_count"])

    # 2. RAM
    ram = checklist.get("ram")
    if isinstance(ram, dict):
        if ram.get("usage_percent") is not None:
            features["memory_usage"] = float(ram["usage_percent"])
        elif ram.get("usage_pct") is not None:
            features["memory_usage"] = float(ram["usage_pct"])

        if ram.get("used_mb") is not None:
            features["memory_used_mb"] = float(ram["used_mb"])
        if ram.get("total_mb") is not None:
            features["memory_total_mb"] = float(ram["total_mb"])
        if ram.get("swap_used_mb") is not None:
            features["swap_used_mb"] = float(ram["swap_used_mb"])

    # 3. Disks
    disks = checklist.get("disks") or checklist.get("disk")
    if isinstance(disks, list) and len(disks) > 0 and isinstance(disks[0], dict):
        d0 = disks[0]
        if d0.get("usage_percent") is not None:
            features["disk_usage"] = float(d0["usage_percent"])
        if d0.get("read_speed_mbps") is not None:
            features["disk_read_mbps"] = float(d0["read_speed_mbps"])
        if d0.get("write_speed_mbps") is not None:
            features["disk_write_mbps"] = float(d0["write_speed_mbps"])
    elif isinstance(disks, dict):
        if disks.get("usage_percent") is not None:
            features["disk_usage"] = float(disks["usage_percent"])
        if disks.get("read_speed_mbps") is not None:
            features["disk_read_mbps"] = float(disks["read_speed_mbps"])
        if disks.get("write_speed_mbps") is not None:
            features["disk_write_mbps"] = float(disks["write_speed_mbps"])

    # 4. Network
    net = checklist.get("network")
    if isinstance(net, list) and len(net) > 0 and isinstance(net[0], dict):
        n0 = net[0]
        if n0.get("download_speed_kbps") is not None:
            features["network_download_kbps"] = float(n0["download_speed_kbps"])
        if n0.get("upload_speed_kbps") is not None:
            features["network_upload_kbps"] = float(n0["upload_speed_kbps"])
    elif isinstance(net, dict):
        if net.get("download_speed_kbps") is not None:
            features["network_download_kbps"] = float(net["download_speed_kbps"])
        if net.get("upload_speed_kbps") is not None:
            features["network_upload_kbps"] = float(net["upload_speed_kbps"])

    # 5. GPU
    gpu = checklist.get("gpu")
    if isinstance(gpu, list) and len(gpu) > 0 and isinstance(gpu[0], dict):
        g0 = gpu[0]
        if g0.get("utilization_percent") is not None:
            features["gpu_usage"] = float(g0["utilization_percent"])
        if g0.get("temperature") is not None:
            features["gpu_temperature"] = float(g0["temperature"])
        if g0.get("power_consumption_watts") is not None:
            features["gpu_power_watts"] = float(g0["power_consumption_watts"])
    elif isinstance(gpu, dict):
        if gpu.get("utilization_percent") is not None:
            features["gpu_usage"] = float(gpu["utilization_percent"])
        if gpu.get("temperature") is not None:
            features["gpu_temperature"] = float(gpu["temperature"])

    # 6. Processes
    procs = checklist.get("processes")
    if isinstance(procs, list) and len(procs) > 0:
        max_cpu = max((float(p.get("cpu_percent", 0.0)) for p in procs if isinstance(p, dict)), default=0.0)
        features["top_process_cpu"] = max_cpu

    # 7. Thermals
    thermals = checklist.get("thermals")
    if isinstance(thermals, dict):
        if thermals.get("cpu_temp") is not None:
            features["cpu_temperature"] = float(thermals["cpu_temp"])
        if thermals.get("gpu_temp") is not None:
            features["gpu_temperature"] = float(thermals["gpu_temp"])
        if thermals.get("disk_temp") is not None:
            features["disk_temperature"] = float(thermals["disk_temp"])

    return features


def normalize_event(event: Any) -> NormalizedTelemetry:
    """Normalizes any TelemetryEvent OR dictionary into a NormalizedTelemetry model."""
    event_id = getattr(event, "id", None) or event.get("id", 0)
    tenant_id = getattr(event, "tenant_id", None) or event.get("tenant_id", "")
    collector_id = getattr(event, "collector_id", None) or event.get("collector_id", "")
    source_id = getattr(event, "source_id", None) or event.get("source_id", "")
    event_time = getattr(event, "event_time", None) or event.get("event_time", datetime.now())
    schema_version = str(getattr(event, "schema_version", None) or event.get("schema_version", "1.0"))
    health_state = getattr(event, "health_state", None) or event.get("health_state", "Good")
    event_category = getattr(event, "event_category", None) or event.get("event_category", "infrastructure")
    severity = getattr(event, "severity", None) or event.get("severity", "low")
    metrics = getattr(event, "metrics", None) or event.get("metrics", {})

    encrypted_logs_present = bool(metrics.get("logs") and metrics["logs"].get("ciphertext"))

    # Extract cleaned / sanitized logs if present in metrics payload
    cleaned_logs = []
    logs_data = metrics.get("logs") if isinstance(metrics, dict) else None
    if isinstance(logs_data, dict):
        if logs_data.get("redacted_events") and isinstance(logs_data["redacted_events"], list):
            cleaned_logs = logs_data["redacted_events"]
        elif logs_data.get("events") and isinstance(logs_data["events"], list):
            cleaned_logs = logs_data["events"]
        elif logs_data.get("summary"):
            cleaned_logs = [{"summary": logs_data["summary"]}]

    if schema_version == "2.0" or "checklist" in metrics:
        features = extract_features_v2(metrics)
    else:
        features = extract_features_v1(metrics)

    # Sanitize NaN / Infinity
    clean_features = {
        k: float(v) for k, v in features.items()
        if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v)
    }

    return NormalizedTelemetry(
        event_id=event_id,
        tenant_id=tenant_id,
        collector_id=collector_id,
        source_id=source_id,
        event_time=event_time,
        schema_version=schema_version,
        health_state=health_state,
        event_category=event_category,
        severity=severity,
        features=clean_features,
        cleaned_logs=cleaned_logs,
        encrypted_logs_present=encrypted_logs_present,
    )
