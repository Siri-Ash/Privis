"""HTTP API client for interacting with Privis SaaS Platform."""

from __future__ import annotations
import uuid
import platform
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import httpx


class PrivisSaaSClient:
    def __init__(self, base_url: str = "https://localhost:8443", timeout: float = 8.0, verify_ssl: bool = False):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.token: Optional[str] = None

    def update_base_url(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    # ── Authentication ─────────────────────────────────────────────────
    def login(self, email: str, password: str) -> Dict[str, Any]:
        """Authenticates with SaaS and returns JWT token and organization info."""
        url = f"{self.base_url}/api/auth/login"
        with httpx.Client(timeout=self.timeout, verify=self.verify_ssl) as client:
            resp = client.post(url, json={"email": email, "password": password})
            if resp.status_code != 200:
                detail = "Login failed"
                try:
                    detail = resp.json().get("detail", detail)
                except Exception:
                    pass
                raise RuntimeError(detail)
            data = resp.json()
            self.token = data.get("access_token")
            return data

    def get_collectors(self, token: Optional[str] = None) -> List[Dict[str, Any]]:
        """Fetches all collectors provisioned for the current tenant."""
        tok = token or self.token
        headers = {}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        url = f"{self.base_url}/api/collectors"
        with httpx.Client(timeout=self.timeout, headers=headers, verify=self.verify_ssl) as client:
            resp = client.get(url)
            if resp.status_code != 200:
                raise RuntimeError(f"Failed to fetch collectors: {resp.status_code}")
            return resp.json()

    def provision_collector(self, collector_name: str, region: str = "local", token: Optional[str] = None) -> Dict[str, Any]:
        """Provisions a new collector on SaaS and returns its ID and raw API key."""
        tok = token or self.token
        headers = {"Content-Type": "application/json"}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        url = f"{self.base_url}/api/collectors"
        with httpx.Client(timeout=self.timeout, headers=headers, verify=self.verify_ssl) as client:
            resp = client.post(url, json={"collector_name": collector_name, "region": region})
            if resp.status_code != 200:
                raise RuntimeError(f"Provisioning failed: {resp.text}")
            return resp.json()

    # ── Heartbeat & Telemetry ──────────────────────────────────────────
    def send_heartbeat(self, collector_id: str, api_key: str, cpu_usage: float, memory_usage: float) -> Dict[str, Any]:
        """Transmits periodic heartbeat to SaaS."""
        url = f"{self.base_url}/api/v1/heartbeat"
        headers = {
            "X-API-Key": api_key,
            "Content-Type": "application/json",
        }
        body = {
            "collector_id": collector_id,
            "collector_status": "healthy",
            "collector_cpu_usage": round(cpu_usage, 1),
            "collector_memory_usage": round(memory_usage, 1),
        }
        with httpx.Client(timeout=self.timeout, headers=headers, verify=self.verify_ssl) as client:
            resp = client.post(url, json=body)
            if resp.status_code != 200:
                raise RuntimeError(f"Heartbeat rejected ({resp.status_code}): {resp.text}")
            return resp.json()

    def send_telemetry(self, collector_id: str, api_key: str, metrics: Dict[str, Any], logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Transmits real-time hardware telemetry and sanitized logs."""
        url = f"{self.base_url}/api/v1/telemetry"
        headers = {
            "X-API-Key": api_key,
            "Content-Type": "application/json",
        }
        cpu_usage = metrics.get("cpu", {}).get("overall_usage", 0.0)
        health = "Good" if cpu_usage < 80 else ("Fair" if cpu_usage < 90 else "Poor")

        payload = {
            "schema_version": "2.0",
            "payload_id": str(uuid.uuid4()),
            "collector_id": collector_id,
            "source_id": platform.node(),
            "event_time": datetime.now(timezone.utc).isoformat(),
            "source_timezone": "UTC",
            "health_state": health,
            "event_category": "infrastructure",
            "severity": "low" if health == "Good" else ("medium" if health == "Fair" else "critical"),
            "alert_context": "Real-time PC telemetry transmission",
            "metrics": {
                "checklist": metrics,
                "logs": {
                    "mode": "redacted_metadata",
                    "summary": f"Cleaned host logs from {platform.node()}",
                    "redacted_events": logs,
                },
            },
        }

        with httpx.Client(timeout=self.timeout, headers=headers, verify=self.verify_ssl) as client:
            resp = client.post(url, json=payload)
            if resp.status_code != 200:
                raise RuntimeError(f"Telemetry rejected ({resp.status_code}): {resp.text}")
            return payload

    def test_connection(self) -> Dict[str, Any]:
        """Checks if the SaaS server is reachable and active."""
        url = f"{self.base_url}/api/dashboard/stats"
        with httpx.Client(timeout=self.timeout, verify=self.verify_ssl) as client:
            resp = client.get(url)
            if resp.status_code != 200:
                raise RuntimeError(f"Server returned HTTP {resp.status_code}")
            return resp.json()
