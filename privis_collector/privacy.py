"""Strict outbound field allow-listing for privacy-preserving telemetry."""
from __future__ import annotations
import re
import hashlib
import hmac
from typing import Any

# Approved flat numeric metadata. Expand only after explicit privacy review.
ALLOWED_METRICS = {
    "cpu_usage", "memory_usage", "disk_usage", "network_rx_bytes", "network_tx_bytes",
    "tcp_probe_target_count", "tcp_probe_success_count", "tcp_probe_failure_count", "tcp_connect_latency_ms_avg", "tcp_connect_latency_ms_max", "tcp_connect_failure_percent",
    "network_rx_bytes_per_sec", "network_tx_bytes_per_sec", "window_seconds", "response_time_ms", "http_5xx_count",
    "authentication_failures_count", "risk_score", "process_count", "process_threads", "process_memory_percent",
    "system_warning_count", "system_error_count", "authentication_failures_count", "auth_failure_count",
    "service_total_count", "service_running_count", "service_stopped_count", "collector_cpu_usage", "collector_memory_usage",
    "application_log_files_monitored", "application_warning_count", "application_error_count", "application_sensitive_line_count_redacted",
    "syslog_message_count", "syslog_error_count", "syslog_warning_count", "syslog_auth_failure_count",
    "flow_record_count", "flow_packet_count", "flow_octet_count", "flow_export_packet_count",
    "snmp_device_count", "snmp_device_poll_failure_count", "snmp_interface_in_octets", "snmp_interface_out_octets",
    "cpu_overall_usage", "cpu_frequency_mhz", "cpu_core_count", "ram_total_mb", "ram_used_mb", "ram_available_mb",
    "ram_usage_percent", "ram_cached_mb", "swap_used_mb", "disk_count", "network_interface_count", "battery_percentage",
    "battery_present", "gpu_count", "gpu_utilization_percent", "gpu_vram_total_mb", "gpu_vram_used_mb", "gpu_temperature_c",
    "gpu_power_watts", "cpu_temperature_c", "disk_read_mbps", "disk_write_mbps", "uptime_seconds", "os_version_major",
    "architecture_bits", "snmp_interface_count", "snmp_interface_up_count", "critical_service_count",
    "critical_service_failed_count", "snmp_interface_error_count", "snmp_interface_discard_count",
    "log_record_count", "http_request_count", "http_4xx_count", "http_5xx_count",
    "log_error_count", "log_warning_count", "auth_failure_count", "sensitive_record_count",
    "log_source_files_discovered", "log_source_files_inaccessible", "log_source_files_stale",
    "log_bytes_processed", "container_count_discovered", "container_log_collection_failure_count",
    "container_runtime_unavailable_count", "kubernetes_api_unavailable_count"
}

# Explicit nested schemas. Identity-bearing names, paths, addresses, commands,
# hostnames, raw messages and arbitrary nested keys are intentionally excluded.
NESTED_SCHEMAS = {
    "cpu": {"overall_usage", "per_core_usage", "frequency_mhz", "core_count", "temperature"},
    "ram": {"total_mb", "used_mb", "available_mb", "usage_percent", "cached_mb", "swap_used_mb"},
    "disks": {"total_gb", "used_gb", "free_gb", "usage_percent"},
    "network": {"download_speed_kbps", "upload_speed_kbps", "total_sent_mb", "total_received_mb"},
    "gpu": {"utilization_percent", "vram_total_mb", "vram_used_mb", "temperature", "power_consumption_watts"},
    "system": {"os", "os_version", "architecture", "uptime_seconds"},
    "battery": {"battery_percentage", "charging_status"},
    "thermals": {"cpu_temp", "gpu_temp", "disk_temp"},
}
SECRET_PATTERNS = [
    re.compile(r"(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|client_secret|access_token|refresh_token)\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)(authorization\s*[:=]\s*)(?:basic|bearer)\s+[^\s,;]+"),
    re.compile(r"(?i)(cookie|set-cookie)\s*[:=]\s*[^\r\n]+"),
    re.compile(r"(?i)https?://[^:/\s@]+:[^@/\s]+@[^\s]+"),
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    re.compile(r"\b\d{12,19}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

def _clean_scalar(value: Any, key: str = ""):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str) and key in {"os", "os_version", "architecture", "charging_status"}:
        return " ".join(value.split())[:80]
    return None

def sanitize_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    """Apply allow-lists recursively; never pass arbitrary nested content."""
    clean: dict[str, Any] = {}
    for key, value in metrics.items():
        if key == "logs" and isinstance(value, dict):
            # SaaS-approved redacted log metadata contract. No raw message or source identity fields.
            if value.get("mode") != "redacted_metadata" or not isinstance(value.get("redacted_events"), list):
                continue
            safe_events = []
            allowed_types = {"http_access", "authentication_failure", "application_error", "application_warning", "application_info"}
            allowed_summaries = {
                "HTTP client error response observed", "HTTP server error response observed",
                "Authentication failure observed", "Application error observed",
                "Application warning observed", "Application informational event observed",
            }
            for event in value["redacted_events"][:25]:
                if not isinstance(event, dict):
                    continue
                event_type = event.get("event_type")
                severity = event.get("severity")
                summary = event.get("summary")
                if event_type in allowed_types and severity in {"info", "warning", "error", "critical"} and summary in allowed_summaries:
                    safe_events.append({"event_type": event_type, "severity": severity, "summary": summary})
            clean[key] = {"mode": "redacted_metadata", "redacted_events": safe_events}
            continue
        if key in ALLOWED_METRICS:
            scalar = _clean_scalar(value, key)
            if scalar is not None:
                clean[key] = scalar
            continue
        allowed = NESTED_SCHEMAS.get(key)
        if not allowed:
            continue
        if key in {"disks", "network", "gpu"} and isinstance(value, list):
            rows = []
            for row in value[:32]:
                if not isinstance(row, dict):
                    continue
                item = {k: _clean_scalar(v, k) for k, v in row.items() if k in allowed}
                rows.append({k: v for k, v in item.items() if v is not None})
            clean[key] = rows or None
        elif isinstance(value, dict):
            item = {k: _clean_scalar(v, k) for k, v in value.items() if k in allowed}
            item = {k: v for k, v in item.items() if v is not None}
            if key == "cpu" and isinstance(value.get("per_core_usage"), list):
                item["per_core_usage"] = [float(x) for x in value["per_core_usage"][:256] if isinstance(x, (int, float))]
            clean[key] = item
        else:
            continue
    return clean

def sanitize_context(text: str | None) -> str | None:
    """Conservatively scrub common secrets and direct identifiers from short context."""
    if text is None:
        return None
    result = str(text)
    for pattern in SECRET_PATTERNS:
        result = pattern.sub(lambda m: (m.group(1) + "[REDACTED]") if m.lastindex else "[REDACTED]", result)
    # Redact query-string credentials even when the parameter name is unfamiliar.
    result = re.sub(r"(?i)([?&](?:password|token|secret|key|auth|signature|credential)=[^&\\s]+)", "[REDACTED]", result)
    result = re.sub(r"\\b\\d{12,19}\\b", "[REDACTED_NUMBER]", result)
    return " ".join(result.split())[:300]


def pseudonymize_source_id(source_id: Any, key_material: str) -> str | None:
    """Stable, collector-scoped pseudonym; raw source labels never leave the host."""
    if source_id is None:
        return None
    raw = str(source_id).strip()
    if not raw:
        return None
    digest = hmac.new(key_material.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()[:20]
    return "src_" + digest


def sanitize_event_payload(event: dict[str, Any], collector_id: str, pseudonym_key: str | None = None) -> dict[str, Any]:
    """Build the only shape permitted to cross the collector egress boundary."""
    allowed_top = {"payload_id", "source_id", "event_time", "source_timezone", "event_category", "severity", "health_state", "schema_version", "alert_context"}
    result = {k: event[k] for k in allowed_top if k in event and event[k] is not None}
    if "source_id" in result:
        result["source_id"] = pseudonymize_source_id(result["source_id"], pseudonym_key or collector_id)
    result["collector_id"] = collector_id
    result["metrics"] = sanitize_metrics(event.get("metrics") if isinstance(event.get("metrics"), dict) else {})
    if "alert_context" in result:
        result["alert_context"] = sanitize_context(str(result["alert_context"]))
    # Deliberately never forward event.logs, arbitrary metadata, hostnames or raw records.
    return result
