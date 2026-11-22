"""Background collector daemon thread for continuous transmission."""

from __future__ import annotations
import time
import threading
from datetime import datetime, timezone
from typing import Optional, Callable, Dict, Any

from .config import CollectorConfig
from .host_metrics import HostMetricsCollector
from .client import PrivisSaaSClient
from .privacy import sanitize_log_entries


class CollectorDaemon:
    def __init__(self, config: CollectorConfig, on_event_callback: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.config = config
        self.on_event_callback = on_event_callback
        self.metrics_collector = HostMetricsCollector(exclude_processes=config.exclude_processes)
        self.client = PrivisSaaSClient(base_url=config.saas_base_url)

        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._lock = threading.Lock()

        # Telemetry statistics
        self.events_sent = 0
        self.heartbeats_sent = 0
        self.last_sent_time: Optional[str] = None
        self.last_error: Optional[str] = None
        self.last_latency_ms: float = 0.0
        self.status = "STOPPED"

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        """Starts background streaming thread."""
        with self._lock:
            if self._running:
                return
            if not self.config.collector_id or not self.config.api_key:
                raise ValueError("Collector ID and API Key must be configured before starting.")

            self._running = True
            self.status = "RUNNING"
            self.last_error = None
            self.client.update_base_url(self.config.saas_base_url)

            self._thread = threading.Thread(target=self._run_loop, daemon=True, name="PrivisCollectorThread")
            self._thread.start()

    def stop(self) -> None:
        """Stops background streaming thread."""
        with self._lock:
            self._running = False
            self.status = "STOPPED"

    def _run_loop(self) -> None:
        last_hb = 0.0
        while self._running:
            now = time.time()
            try:
                # 1. Periodic Heartbeat every 15s
                if now - last_hb >= 15.0:
                    metrics = self.metrics_collector.collect()
                    cpu = metrics["cpu"]["overall_usage"]
                    ram = metrics["ram"]["usage_percent"]
                    self.client.send_heartbeat(
                        collector_id=self.config.collector_id,
                        api_key=self.config.api_key,
                        cpu_usage=cpu,
                        memory_usage=ram,
                    )
                    self.heartbeats_sent += 1
                    last_hb = now

                # 2. Hardware metrics & sanitized logs
                t0 = time.time()
                metrics = self.metrics_collector.collect()
                raw_logs = [
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "level": "INFO",
                        "msg": f"Host agent running normally. Profile: {self.config.profile}. Subsystems nominal.",
                    }
                ]
                if metrics["ram"]["usage_percent"] > 85.0:
                    raw_logs.append({
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "level": "WARN",
                        "msg": f"RAM utilization elevated at {metrics['ram']['usage_percent']:.1f}%",
                    })

                clean_logs = sanitize_log_entries(raw_logs) if self.config.pii_redaction_enabled else raw_logs

                payload = self.client.send_telemetry(
                    collector_id=self.config.collector_id,
                    api_key=self.config.api_key,
                    metrics=metrics,
                    logs=clean_logs,
                )

                self.last_latency_ms = round((time.time() - t0) * 1000, 1)
                self.events_sent += 1
                self.last_sent_time = datetime.now().strftime("%H:%M:%S")
                self.last_error = None
                self.status = "STREAMING (1s)"

                if self.on_event_callback:
                    self.on_event_callback(payload)

            except Exception as e:
                self.last_error = str(e)
                self.status = "CONNECT ERROR"

            # Sleep according to configured cadence
            time.sleep(self.config.interval_seconds)
