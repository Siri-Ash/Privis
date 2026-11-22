"""Configuration management for Privis Local Collector."""

from __future__ import annotations
import os
import json
from pathlib import Path
from typing import Dict, Any


CONFIG_FILE = Path(__file__).parent / "collector_config.json"

DEFAULT_SETTINGS: Dict[str, Any] = {
    "saas_base_url": "https://localhost:8443",
    "collector_id": "col-flipkart-blr-01",
    "api_key": "privis_key_flipkart_bengaluru_secret",
    "interval_seconds": 1.0,
    "profile": "server",
    "pii_redaction_enabled": True,
    "exclude_processes": [
        "System Idle Process", "System", "Registry", "Idle",
        "Memory Compression", "Secure System"
    ],
    "tenant_email": "",
    "tenant_name": "",
}

PROFILES = {
    "server": "Host hardware metrics and sanitized system/application logs.",
    "web": "Server profile plus web-server log collection (IIS, Nginx, Apache).",
    "docker": "Host metrics, discovered logs, and Docker container summaries.",
    "kubernetes": "Host metrics and Kubernetes node/pod telemetry.",
    "network": "Enhanced network interfaces, throughput and packet socket checks.",
    "all": "Comprehensive telemetry: host, containers, web, and network."
}


class CollectorConfig:
    def __init__(self, config_path: Path = CONFIG_FILE):
        self.config_path = config_path
        self.data: Dict[str, Any] = dict(DEFAULT_SETTINGS)
        self.load()

    def load(self) -> None:
        """Loads configuration from JSON file or environment variables."""
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                    self.data.update(saved)
            except Exception:
                pass

        # Environment variable overrides
        if "PRIVIS_SAAS_URL" in os.environ:
            self.data["saas_base_url"] = os.environ["PRIVIS_SAAS_URL"]
        if "PRIVIS_COLLECTOR_ID" in os.environ:
            self.data["collector_id"] = os.environ["PRIVIS_COLLECTOR_ID"]
        if "PRIVIS_API_KEY" in os.environ:
            self.data["api_key"] = os.environ["PRIVIS_API_KEY"]

    def save(self) -> None:
        """Saves current configuration to local JSON file."""
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)
        except Exception as e:
            print(f"[CONFIG] Error saving config: {e}")

    @property
    def saas_base_url(self) -> str:
        return str(self.data.get("saas_base_url", "http://localhost:8080")).rstrip("/")

    @saas_base_url.setter
    def saas_base_url(self, val: str):
        self.data["saas_base_url"] = str(val).rstrip("/")

    @property
    def collector_id(self) -> str:
        return str(self.data.get("collector_id", "")).strip()

    @collector_id.setter
    def collector_id(self, val: str):
        self.data["collector_id"] = str(val).strip()

    @property
    def api_key(self) -> str:
        return str(self.data.get("api_key", "")).strip()

    @api_key.setter
    def api_key(self, val: str):
        self.data["api_key"] = str(val).strip()

    @property
    def interval_seconds(self) -> float:
        try:
            return max(0.5, float(self.data.get("interval_seconds", 1.0)))
        except (ValueError, TypeError):
            return 1.0

    @interval_seconds.setter
    def interval_seconds(self, val: float):
        self.data["interval_seconds"] = max(0.5, float(val))

    @property
    def profile(self) -> str:
        return str(self.data.get("profile", "server"))

    @profile.setter
    def profile(self, val: str):
        if val in PROFILES:
            self.data["profile"] = val

    @property
    def pii_redaction_enabled(self) -> bool:
        return bool(self.data.get("pii_redaction_enabled", True))

    @pii_redaction_enabled.setter
    def pii_redaction_enabled(self, val: bool):
        self.data["pii_redaction_enabled"] = bool(val)

    @property
    def exclude_processes(self) -> set:
        return set(self.data.get("exclude_processes", []))

    @property
    def tenant_email(self) -> str:
        return str(self.data.get("tenant_email", ""))

    @tenant_email.setter
    def tenant_email(self, val: str):
        self.data["tenant_email"] = str(val)

    @property
    def tenant_name(self) -> str:
        return str(self.data.get("tenant_name", ""))

    @tenant_name.setter
    def tenant_name(self, val: str):
        self.data["tenant_name"] = str(val)
