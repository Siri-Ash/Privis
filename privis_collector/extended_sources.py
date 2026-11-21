"""Cross-platform local service, event-log and collector health summaries.
Raw event messages, service names and network addresses are never exported."""
from __future__ import annotations
import platform, re, subprocess
from datetime import datetime, timezone
from uuid import uuid4
import psutil
from .models import TelemetryEvent
from .host_metrics import _source_timezone
from .privacy import sanitize_metrics


def _event_log_counts(state=None) -> dict:
    """Incrementally aggregate new OS events; raw messages never leave the host."""
    import json
    import xml.etree.ElementTree as ET
    counts = {"system_warning_count": 0, "system_error_count": 0, "auth_failure_count": 0}
    try:
        if platform.system() == "Windows":
            for log in ("System", "Application", "Security"):
                key = f"winevent_record_id:{log}"
                last_id = int(state.get(key, 0)) if state else 0
                level_filter = "(Level=1 or Level=2 or Level=3 or EventID=4625)" if log == "Security" else "(Level=1 or Level=2 or Level=3)"
                query = f"*[System[(EventRecordID > {last_id}) and {level_filter}]]"
                p = subprocess.run(["wevtutil", "qe", log, f"/q:{query}", "/f:xml", "/rd:false"], capture_output=True, text=True, timeout=15, check=False)
                if p.returncode != 0 or not p.stdout.strip():
                    continue
                max_id = last_id
                # wevtutil emits one or more Event XML roots; wrap fragments for safe parsing.
                root = ET.fromstring("<Events>" + p.stdout.replace("<?xml version=\"1.0\"?>", "") + "</Events>")
                for item in root:
                    system = item.find("{*}System")
                    if system is None: continue
                    rid = system.findtext("{*}EventRecordID")
                    eid = system.findtext("{*}EventID")
                    level = system.findtext("{*}Level")
                    if rid and rid.isdigit(): max_id = max(max_id, int(rid))
                    if level in {"1", "2"}: counts["system_error_count"] += 1
                    elif level == "3": counts["system_warning_count"] += 1
                    if log == "Security" and eid == "4625": counts["auth_failure_count"] += 1
                if state and max_id > last_id: state.set(key, max_id)
        elif platform.system() == "Linux":
            key = "journald_cursor:warning"
            cursor = state.get(key) if state else None
            cmd = ["journalctl", "-p", "warning", "--no-pager", "-o", "json"]
            if cursor: cmd.insert(1, f"--after-cursor={cursor}")
            else: cmd[1:1] = ["-n", "1000"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
            latest = cursor
            for line in p.stdout.splitlines():
                try: entry = json.loads(line)
                except (ValueError, TypeError): continue
                priority = int(entry.get("PRIORITY", 4))
                counts["system_error_count" if priority <= 3 else "system_warning_count"] += 1
                if entry.get("_COMM") in {"sshd", "sudo", "su"} and any(x in str(entry.get("MESSAGE", "")).lower() for x in ("authentication failure", "failed password", "auth failure")):
                    counts["auth_failure_count"] += 1
                latest = entry.get("__CURSOR", latest)
            if state and latest and latest != cursor: state.set(key, latest)
    except (OSError, subprocess.TimeoutExpired, ET.ParseError, ValueError):
        pass
    return counts


def _service_counts() -> dict:
    total = running = stopped = 0
    try:
        if platform.system() == "Windows":
            for svc in psutil.win_service_iter():
                try:
                    total += 1
                    running += svc.status() == "running"
                    stopped += svc.status() == "stopped"
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    continue
        elif platform.system() == "Linux":
            p = subprocess.run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"], capture_output=True, text=True, timeout=8, check=False)
            for line in p.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 4:
                    total += 1
                    running += fields[2] == "active"
                    stopped += fields[2] in {"inactive", "failed"}
    except (OSError, subprocess.TimeoutExpired, AttributeError):
        pass
    return {"service_total_count": int(total), "service_running_count": int(running), "service_stopped_count": int(stopped)}



def collect_service_event(critical_services: str = "") -> TelemetryEvent:
    metrics = _service_counts()
    names = [x.strip() for x in critical_services.split(",") if x.strip()][:50]
    failed = 0
    for name in names:
        try:
            if platform.system() == "Windows":
                service = psutil.win_service_get(name)
                active = service.status() == "running"
            elif platform.system() == "Linux":
                p = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=5, check=False)
                active = p.stdout.strip() == "active"
            else:
                active = True
            if not active: failed += 1
        except (OSError, psutil.Error, subprocess.TimeoutExpired):
            failed += 1
    metrics.update({"critical_service_count": len(names), "critical_service_failed_count": failed})
    metrics = sanitize_metrics(metrics)
    sev = "high" if failed else "low"
    context = f"{failed} configured critical service(s) are not running" if failed else None
    return TelemetryEvent(payload_id=uuid4(), source_id="service_summary", event_time=datetime.now(timezone.utc), source_timezone=_source_timezone(), metrics=metrics, health_state="Poor" if failed else "Good", event_category="infrastructure", severity=sev, alert_context=context)


def collect_security_event(state=None) -> TelemetryEvent:
    metrics = sanitize_metrics(_event_log_counts(state))
    failures = metrics.get("auth_failure_count", 0)
    sev = "high" if failures >= 10 else "medium" if failures >= 3 else "low"
    return TelemetryEvent(payload_id=uuid4(), source_id="local_security_summary", event_time=datetime.now(timezone.utc), source_timezone=_source_timezone(), metrics=metrics, health_state="Fair" if sev == "high" else "Good", event_category="security", severity=sev, alert_context="Repeated authentication failures observed in local event sources" if failures >= 3 else None)


def collect_collector_health_event() -> TelemetryEvent:
    proc = psutil.Process()
    try:
        cpu = min(100.0, float(proc.cpu_percent(interval=0.1)))
        rss = float(proc.memory_info().rss)
        total = float(psutil.virtual_memory().total or 1)
        mem_pct = round(rss / total * 100, 4)
    except (psutil.Error, OSError):
        cpu, mem_pct = 0.0, 0.0
    metrics = sanitize_metrics({"collector_cpu_usage": round(cpu, 2), "collector_memory_usage": mem_pct})
    return TelemetryEvent(payload_id=uuid4(), source_id="collector_health", event_time=datetime.now(timezone.utc), source_timezone=_source_timezone(), metrics=metrics, health_state="Good", event_category="infrastructure", severity="low", alert_context=None)
