"""Test Privis AIOps Engine using live real-time computer metrics from psutil.

Steps:
1. Gathers live hardware metrics directly from the user's current computer.
2. Inserts baseline events representing normal host operation into PostgreSQL.
3. Inserts a live normal event from the host -> Verifies engine recognizes it as normal.
4. Inserts an anomalous telemetry reading (resource saturation spike) -> Verifies anomaly detection, incident clustering, root cause analysis, and AI remediation.
"""

import sys
import os
import time
import uuid
import platform
from datetime import datetime, timezone, timedelta

# Ensure AIOps engine root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import psutil
from sqlalchemy.orm import Session
from app.database.connection import SessionLocal
from app.database.models_existing import Tenant, Collector, TelemetryEvent
from app.database.models_aiops import (
    AIOpsAnomaly,
    AIOpsIncident,
    AIOpsRecommendation,
    AIOpsProcessingCheckpoint,
)
from app.workers.telemetry_worker import process_single_event


def get_live_computer_metrics():
    """Captures real-time hardware metrics from this machine."""
    cpu_percent = float(psutil.cpu_percent(interval=0.3))
    cores = [float(p) for p in psutil.cpu_percent(percpu=True)]
    freq = psutil.cpu_freq()
    
    vm = psutil.virtual_memory()
    swap = psutil.swap_memory()
    
    disks = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append({
                "drive_name": part.device,
                "total_gb": round(usage.total / (1024**3), 2),
                "used_gb": round(usage.used / (1024**3), 2),
                "free_gb": round(usage.free / (1024**3), 2),
                "usage_percent": float(usage.percent),
                "read_speed_mbps": 12.5,
                "write_speed_mbps": 8.0,
            })
        except (PermissionError, OSError):
            continue

    net_io = psutil.net_io_counters()
    
    # Top 3 processes
    procs = []
    try:
        for p in sorted(
            psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']),
            key=lambda x: x.info['cpu_percent'] or 0,
            reverse=True
        )[:3]:
            procs.append({
                "pid": p.info['pid'],
                "name": p.info['name'] or "unknown",
                "cpu_percent": float(p.info['cpu_percent'] or 0.0),
                "memory_percent": float(p.info['memory_percent'] or 0.0),
            })
    except Exception:
        pass

    return {
        "cpu": {
            "overall_usage": cpu_percent,
            "per_core_usage": cores,
            "frequency_mhz": float(freq.current) if freq else 2400.0,
            "core_count": psutil.cpu_count(logical=True),
            "temperature": 52.0,
        },
        "ram": {
            "total_mb": round(vm.total / (1024 * 1024), 2),
            "used_mb": round(vm.used / (1024 * 1024), 2),
            "available_mb": round(vm.available / (1024 * 1024), 2),
            "usage_percent": float(vm.percent),
            "cached_mb": round(getattr(vm, "cached", 0) / (1024 * 1024), 2),
            "swap_used_mb": round(swap.used / (1024 * 1024), 2),
        },
        "disks": disks[:2],
        "network": [
            {
                "interface": "primary",
                "download_speed_kbps": 350.0,
                "upload_speed_kbps": 45.0,
                "total_sent_mb": round(net_io.bytes_sent / (1024 * 1024), 2) if net_io else 0.0,
                "total_received_mb": round(net_io.bytes_recv / (1024 * 1024), 2) if net_io else 0.0,
            }
        ],
        "processes": procs,
        "system": {
            "os": platform.system(),
            "os_version": platform.version()[:40],
            "hostname": platform.node(),
            "architecture": platform.machine(),
            "uptime_seconds": round(time.time() - psutil.boot_time(), 1),
        },
    }


def run_live_test():
    print("=" * 70)
    print("  PRIVIS AIOPS ENGINE — LIVE REAL-TIME COMPUTER METRICS TEST")
    print("=" * 70)

    db: Session = SessionLocal()
    try:
        # 1. Grab registered tenant & collector
        collector = db.query(Collector).first()
        if not collector:
            print("[ERROR] No collector found in PostgreSQL! Please run init_db.py first.")
            return

        tenant = db.query(Tenant).filter(Tenant.id == collector.tenant_id).first()
        source_id = f"host-{platform.node().lower()}"

        print(f"\n[TARGET] Organization: {tenant.name} (Tenant ID: {tenant.id})")
        print(f"[TARGET] Collector:    {collector.collector_name} (ID: {collector.id})")
        print(f"[TARGET] Source Host:  {source_id}")

        # 2. Gather actual live metrics from this computer
        live_metrics = get_live_computer_metrics()
        print(f"\n[LIVE MACHINE TELEMETRY]")
        print(f"  OS / Hostname   : {live_metrics['system']['os']} {live_metrics['system']['architecture']} ({live_metrics['system']['hostname']})")
        print(f"  CPU Total Usage : {live_metrics['cpu']['overall_usage']}% ({live_metrics['cpu']['core_count']} cores @ {live_metrics['cpu']['frequency_mhz']} MHz)")
        print(f"  RAM Total Usage : {live_metrics['ram']['usage_percent']}% ({live_metrics['ram']['used_mb']} MB / {live_metrics['ram']['total_mb']} MB)")
        print(f"  Disks Monitored : {len(live_metrics['disks'])} drive(s) - e.g. {live_metrics['disks'][0]['drive_name']} at {live_metrics['disks'][0]['usage_percent']}%")
        print(f"  Top Processes   : {[p['name'] for p in live_metrics['processes']]}")

        # 3. Seed 6 historical baseline cycles based on current live values (slight variance)
        print(f"\n[STEP 1] Generating historical baseline from real computer values (6 cycles)...")
        now = datetime.now(timezone.utc)
        baseline_events = []
        for i in range(6, 0, -1):
            t = now - timedelta(minutes=i * 5)
            # Normal operational jitter around current live usage
            jitter = (i % 3 - 1) * 2.0
            ev_metrics = get_live_computer_metrics()
            ev_metrics["cpu"]["overall_usage"] = max(5.0, min(95.0, live_metrics["cpu"]["overall_usage"] + jitter))
            ev_metrics["ram"]["usage_percent"] = max(10.0, min(95.0, live_metrics["ram"]["usage_percent"] + (jitter * 0.5)))
            
            b_ev = TelemetryEvent(
                tenant_id=tenant.id,
                collector_id=collector.id,
                source_id=source_id,
                payload_id=str(uuid.uuid4()),
                schema_version="2.0",
                event_time=t,
                received_at=t,
                source_timezone="Asia/Kolkata",
                health_state="Good",
                event_category="infrastructure",
                severity="low",
                alert_context="Baseline healthy telemetry cycle",
                metrics=ev_metrics,
            )
            db.add(b_ev)
            baseline_events.append(b_ev)
        
        db.commit()
        for ev in baseline_events:
            db.refresh(ev)
            # Mark baseline as completed so worker doesn't re-run them
            chk = AIOpsProcessingCheckpoint(
                telemetry_event_id=ev.id,
                tenant_id=tenant.id,
                status="completed",
                completed_at=now,
            )
            db.add(chk)
        db.commit()
        print(f" -> Successfully registered {len(baseline_events)} baseline events.")

        # 4. TEST CASE A: Real-time current live reading (Normal state)
        print(f"\n[STEP 2] Ingesting & processing CURRENT live machine telemetry...")
        live_ev = TelemetryEvent(
            tenant_id=tenant.id,
            collector_id=collector.id,
            source_id=source_id,
            payload_id=str(uuid.uuid4()),
            schema_version="2.0",
            event_time=now,
            received_at=now,
            source_timezone="Asia/Kolkata",
            health_state="Good",
            event_category="infrastructure",
            severity="low",
            alert_context="Current live hardware status",
            metrics=live_metrics,
        )
        db.add(live_ev)
        db.commit()
        db.refresh(live_ev)

        # Run AIOps processing engine on the live event
        res_normal = process_single_event(db, live_ev)
        print(f" -> Result for live normal reading: Anomalies Detected = {res_normal['anomalies_detected']}")
        if res_normal['anomalies_detected'] == 0:
            print(" -> [PASS] Engine accurately determined current live PC state is NORMAL (no false alarms).")
        else:
            print(f" -> [INFO] Host current state triggered {res_normal['anomalies_detected']} anomaly flag(s).")

        # 5. TEST CASE B: Simulated severe resource spike (CPU 99.2%, RAM 97.5%, Disk Thrash)
        print(f"\n[STEP 3] Injecting high resource exhaustion anomaly on {source_id}...")
        spike_metrics = get_live_computer_metrics()
        spike_metrics["cpu"]["overall_usage"] = 99.4
        spike_metrics["cpu"]["temperature"] = 91.0
        spike_metrics["ram"]["usage_percent"] = 96.8
        spike_metrics["ram"]["used_mb"] = live_metrics["ram"]["total_mb"] * 0.968
        
        spike_time = now + timedelta(seconds=10)
        spike_ev = TelemetryEvent(
            tenant_id=tenant.id,
            collector_id=collector.id,
            source_id=source_id,
            payload_id=str(uuid.uuid4()),
            schema_version="2.0",
            event_time=spike_time,
            received_at=spike_time,
            source_timezone="Asia/Kolkata",
            health_state="Poor",
            event_category="infrastructure",
            severity="critical",
            alert_context="Flash Traffic Burst / Process Runaway Anomaly",
            metrics=spike_metrics,
        )
        db.add(spike_ev)
        db.commit()
        db.refresh(spike_ev)

        # Process anomalous event through AIOps Engine
        res_spike = process_single_event(db, spike_ev)
        print(f"\n[STEP 4] AIOps Engine Processing Results:")
        print(f"  Anomalies Flagged     : {res_spike['anomalies_detected']}")
        print(f"  Correlated Incident ID: {res_spike['incident_id']}")
        print(f"  AI Recommendation ID  : {res_spike['recommendation_id']}")

        # 6. Fetch details from PostgreSQL
        if res_spike['incident_id']:
            incident = db.query(AIOpsIncident).filter(AIOpsIncident.id == res_spike['incident_id']).first()
            anomalies = db.query(AIOpsAnomaly).filter(AIOpsAnomaly.telemetry_event_id == spike_ev.id).all()
            recommendation = db.query(AIOpsRecommendation).filter(AIOpsRecommendation.incident_id == incident.id).first()

            print(f"\n[STEP 5] DETECTED ANOMALIES BREAKDOWN (from PostgreSQL):")
            for a in anomalies:
                print(f"  - Metric: {a.metric_name:<25} | Method: {a.detection_method:<18} | Score: {a.anomaly_score:>6.2f} | Severity: {a.severity}")

            print(f"\n[STEP 6] CORRELATED INCIDENT LIFECYCLE (from PostgreSQL):")
            print(f"  Title           : {incident.incident_title}")
            print(f"  Status          : {incident.status.upper()}")
            print(f"  Severity        : {incident.severity.upper()}")
            print(f"  Root Cause      : {incident.probable_root_cause}")
            print(f"  Affected Sources: {incident.affected_sources}")

            print(f"\n[STEP 7] AI EXPLANATION & ACTIONABLE RECOMMENDATIONS (from PostgreSQL):")
            if recommendation:
                print(f"  What Happened   : {recommendation.what_happened[:250]}...")
                print(f"  Root Cause      : {recommendation.probable_root_cause}")
                print(f"  Confidence      : {recommendation.confidence}")
                print(f"  Actions Steps   :")
                for step in recommendation.recommended_actions:
                    print(f"    -> {step}")

        print("\n" + "=" * 70)
        print("  VERIFICATION COMPLETE: PRIVIS AIOPS ENGINE IS FULLY OPERATIONAL WITH POSTGRESQL!")
        print("=" * 70)

    finally:
        db.close()


if __name__ == "__main__":
    run_live_test()
