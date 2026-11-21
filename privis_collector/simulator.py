from datetime import datetime, timezone
from uuid import uuid4
from .models import TelemetryEvent
from .privacy import sanitize_metrics, sanitize_context

def simulated_events(count: int = 3) -> list[TelemetryEvent]:
    now = datetime.now(timezone.utc)
    events = []
    for i in range(count):
        cpu = [95.2, 32.5, 71.0, 18.4][i % 4]
        mem = [88.4, 48.2, 69.0, 27.5][i % 4]
        severity = "high" if cpu >= 90 else ("medium" if cpu >= 70 else "low")
        health = "Poor" if cpu >= 90 else ("Fair" if cpu >= 70 else "Good")
        source_id = f"sim_server_{i+1:02d}"
        metrics = sanitize_metrics({
            "cpu_usage": cpu,
            "memory_usage": mem,
            "disk_usage": 72.1,
            "debug_raw_log": "user=alice password=hunter2"
        })
        events.append(TelemetryEvent(
            payload_id=uuid4(),
            source_id=source_id,
            event_time=now,
            source_timezone="UTC",
            metrics=metrics,
            health_state=health,
            event_category="infrastructure",
            severity=severity,
            alert_context=sanitize_context("Simulated infrastructure sample; password=not-a-real-secret" if severity == "high" else None)
        ))
    return events
