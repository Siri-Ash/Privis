"""Privacy-conscious host metrics collection using psutil.

Only aggregate numeric metrics are collected. No hostname, usernames, process
names, command lines, raw logs, file paths, or network addresses are emitted.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from uuid import uuid4
import psutil

from .models import TelemetryEvent
from .privacy import sanitize_metrics


def _max_disk_usage_percent() -> float | None:
    values: list[float] = []
    for partition in psutil.disk_partitions(all=False):
        try:
            # Ignore inaccessible, empty, and removable optical drives.
            usage = psutil.disk_usage(partition.mountpoint)
            if usage.total > 0:
                values.append(float(usage.percent))
        except (PermissionError, OSError):
            continue
    return round(max(values), 2) if values else None


def _source_timezone() -> str:
    # Prefer an IANA zone when the platform exposes it; fall back to UTC.
    try:
        local = datetime.now().astimezone().tzinfo
        key = getattr(local, "key", None)
        if key:
            return key
    except Exception:
        pass
    # Windows commonly exposes a localized timezone name through time.tzname.
    try:
        name = time.tzname[0]
        return name[:50] if name else "UTC"
    except Exception:
        return "UTC"


def _gpu_metrics() -> list[dict]:
    """Best-effort NVIDIA telemetry through nvidia-smi; unsupported GPUs return []."""
    import subprocess, json
    try:
        result = subprocess.run(["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.total,memory.used,temperature.gpu,power.draw", "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=3, check=False)
        if result.returncode != 0:
            return []
        devices = []
        for line in result.stdout.splitlines():
            parts = [x.strip() for x in line.split(",")]
            if len(parts) != 6: continue
            def num(v):
                try: return float(v)
                except ValueError: return None
            devices.append({"utilization_percent": num(parts[1]), "vram_total_mb": num(parts[2]), "vram_used_mb": num(parts[3]), "temperature": num(parts[4]), "power_consumption_watts": num(parts[5])})
        return devices
    except (OSError, subprocess.TimeoutExpired):
        return []


def collect_host_event(sample_seconds: float = 1.0, include_gpu: bool = True) -> TelemetryEvent:
    """Collect a full hardware snapshot. Unsupported sensors are represented as null/empty."""
    if sample_seconds <= 0 or sample_seconds > 30:
        raise ValueError("sample_seconds must be > 0 and <= 30")
    net_before = psutil.net_io_counters(pernic=True)
    disk_before = psutil.disk_io_counters()
    cpu_per_core = [float(x) for x in psutil.cpu_percent(interval=sample_seconds, percpu=True)]
    cpu = round(sum(cpu_per_core) / max(1, len(cpu_per_core)), 2)
    freq = psutil.cpu_freq()
    ram = psutil.virtual_memory(); swap = psutil.swap_memory()
    net_after = psutil.net_io_counters(pernic=True)
    disk_after = psutil.disk_io_counters()
    disks = []
    for part in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(part.mountpoint)
            disks.append({"total_gb": round(u.total/1024**3, 2), "used_gb": round(u.used/1024**3, 2), "free_gb": round(u.free/1024**3, 2), "usage_percent": float(u.percent)})
        except (PermissionError, OSError): continue
    networks=[]
    addrs=psutil.net_if_addrs()
    for nic, io in net_after.items():
        before=net_before.get(nic)
        sent=max(0, io.bytes_sent-(before.bytes_sent if before else io.bytes_sent)); recv=max(0, io.bytes_recv-(before.bytes_recv if before else io.bytes_recv))
        networks.append({"download_speed_kbps": round(recv/ sample_seconds/1024, 2), "upload_speed_kbps": round(sent/sample_seconds/1024, 2), "total_sent_mb": round(io.bytes_sent/1024**2, 2), "total_received_mb": round(io.bytes_recv/1024**2, 2)})
    gpu=_gpu_metrics() if include_gpu else []
    try: battery_obj=psutil.sensors_battery()
    except (OSError, AttributeError): battery_obj=None
    battery={"battery_percentage": float(battery_obj.percent), "charging_status": "charging" if battery_obj.power_plugged else "discharging", "battery_health": None} if battery_obj else None
    thermals={"cpu_temp": None, "gpu_temp": max([g.get("temperature") or 0 for g in gpu], default=0) or None, "disk_temp": None}
    try:
        sensors=psutil.sensors_temperatures()
        vals=[v.current for group in sensors.values() for v in group if v.current is not None]
        if vals: thermals["cpu_temp"]=round(max(vals),1)
    except (AttributeError, OSError): pass
    disk_read=round(max(0,(disk_after.read_bytes-disk_before.read_bytes))/sample_seconds/1024**2,2) if disk_before and disk_after else None
    disk_write=round(max(0,(disk_after.write_bytes-disk_before.write_bytes))/sample_seconds/1024**2,2) if disk_before and disk_after else None
    system={"os": __import__('platform').system(), "os_version": __import__('platform').version()[:40], "architecture": __import__('platform').machine()[:40], "uptime_seconds": round(time.time()-psutil.boot_time(),1)}
    metrics={
      "cpu_usage": cpu, "memory_usage": round(float(ram.percent),2), "disk_usage": _max_disk_usage_percent(),
      "network_rx_bytes": int(sum(max(0,net_after[k].bytes_recv-(net_before[k].bytes_recv if k in net_before else net_after[k].bytes_recv)) for k in net_after)),
      "network_tx_bytes": int(sum(max(0,net_after[k].bytes_sent-(net_before[k].bytes_sent if k in net_before else net_after[k].bytes_sent)) for k in net_after)),
      "network_rx_bytes_per_sec": round(sum(max(0,net_after[k].bytes_recv-(net_before[k].bytes_recv if k in net_before else net_after[k].bytes_recv)) for k in net_after)/sample_seconds,2),
      "network_tx_bytes_per_sec": round(sum(max(0,net_after[k].bytes_sent-(net_before[k].bytes_sent if k in net_before else net_after[k].bytes_sent)) for k in net_after)/sample_seconds,2), "window_seconds": sample_seconds,
      "cpu_overall_usage": cpu, "cpu_frequency_mhz": float(freq.current) if freq else None, "cpu_core_count": psutil.cpu_count(logical=True),
      "ram_total_mb": round(ram.total/1024**2,2), "ram_used_mb": round(ram.used/1024**2,2), "ram_available_mb": round(ram.available/1024**2,2), "ram_usage_percent": float(ram.percent), "ram_cached_mb": round(getattr(ram,'cached',0)/1024**2,2), "swap_used_mb": round(swap.used/1024**2,2),
      "disk_count": len(disks), "network_interface_count": len(networks), "disk_read_mbps": disk_read, "disk_write_mbps": disk_write, "uptime_seconds": system['uptime_seconds'],
      "battery_present": battery is not None, "battery_percentage": battery['battery_percentage'] if battery else None, "gpu_count": len(gpu),
      "gpu_utilization_percent": max([g.get('utilization_percent') or 0 for g in gpu], default=0) if gpu else None,
      "gpu_vram_total_mb": sum(g.get('vram_total_mb') or 0 for g in gpu) if gpu else None, "gpu_vram_used_mb": sum(g.get('vram_used_mb') or 0 for g in gpu) if gpu else None,
      "gpu_temperature_c": thermals['gpu_temp'], "gpu_power_watts": sum(g.get('power_consumption_watts') or 0 for g in gpu) if gpu else None, "cpu_temperature_c": thermals['cpu_temp']
    }
    # Preserve the established flat metric keys while including the richer v2 hardware sections.
    metrics={k:v for k,v in metrics.items() if v is not None}
    metrics.update({"cpu": {"overall_usage":cpu,"per_core_usage":cpu_per_core,"frequency_mhz":float(freq.current) if freq else None,"core_count":psutil.cpu_count(logical=True),"temperature":thermals['cpu_temp']},
      "ram":{"total_mb":round(ram.total/1024**2,2),"used_mb":round(ram.used/1024**2,2),"available_mb":round(ram.available/1024**2,2),"usage_percent":float(ram.percent),"cached_mb":round(getattr(ram,'cached',0)/1024**2,2),"swap_used_mb":round(swap.used/1024**2,2)},
      "disks":disks[:16],"network":networks[:32],"gpu":gpu or None,"system":system,"battery":battery,"thermals":thermals})
    worst=max(cpu,float(ram.percent),float(metrics.get('disk_usage') or 0))
    health,severity=(('Poor','critical') if worst>=98 else ('Poor','high') if worst>=90 else ('Fair','medium') if worst>=80 else ('Good','low'))
    metrics = sanitize_metrics(metrics)
    return TelemetryEvent(payload_id=uuid4(),source_id='host_system',event_time=datetime.now(timezone.utc),source_timezone=_source_timezone(),metrics=metrics,health_state=health,event_category='infrastructure',severity=severity,alert_context=None)


def collect_process_event() -> TelemetryEvent:
    """Collect aggregate process inventory/resource totals without identifying processes."""
    process_count = 0
    thread_count = 0
    memory_bytes = 0
    for proc in psutil.process_iter(attrs=["num_threads", "memory_info"]):
        try:
            info = proc.info
            process_count += 1
            thread_count += int(info.get("num_threads") or 0)
            mem = info.get("memory_info")
            if mem:
                memory_bytes += int(mem.rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

    total_memory = int(psutil.virtual_memory().total or 1)
    metrics = sanitize_metrics({
        "process_count": process_count,
        "process_threads": thread_count,
        "process_memory_percent": round((memory_bytes / total_memory) * 100, 2),
    })
    return TelemetryEvent(
        payload_id=uuid4(),
        source_id="process_summary",
        event_time=datetime.now(timezone.utc),
        source_timezone=_source_timezone(),
        metrics=metrics,
        health_state="Good",
        event_category="infrastructure",
        severity="low",
        alert_context=None,
    )
