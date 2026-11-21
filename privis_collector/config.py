from pathlib import Path
from urllib.parse import urlsplit
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from .onboarding import config_path, default_data_dir

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PRIVIS_", extra="ignore")
    saas_base_url: str = ""
    api_key: str = ""
    collector_id: str = ""
    queue_path: Path = default_data_dir() / "collector_queue.sqlite3"
    schema_version: str = "1.0"
    telemetry_path: str = "/api/v1/telemetry"
    request_timeout_seconds: float = Field(default=15, gt=0, le=120)
    max_events_per_request: int = Field(default=100, ge=1, le=1000)
    max_request_bytes: int = Field(default=262144, ge=1024)
    tls_verify: bool = True
    allow_insecure_http: bool = False
    application_log_glob: str = ""
    log_auto_discovery: bool = True
    docker_logs_enabled: bool = False
    kubernetes_logs_enabled: bool = False
    container_max_sources: int = Field(default=100, ge=1, le=1000)
    local_log_archive_enabled: bool = False
    local_log_archive_path: Path = Path("./data/encrypted-logs")
    local_log_archive_retention_days: int = Field(default=7, ge=1, le=365)
    local_log_archive_max_bytes: int = Field(default=536870912, ge=1048576, le=10737418240)
    syslog_bind_host: str = ""
    syslog_bind_port: int = Field(default=5514, ge=1, le=65535)
    netflow_bind_host: str = ""
    netflow_bind_port: int = Field(default=2055, ge=1, le=65535)
    snmp_targets: str = ""
    tcp_probe_targets: str = ""
    tcp_probe_timeout_seconds: float = Field(default=2.0, gt=0, le=10)
    snmp_community: str = "public"
    critical_services: str = ""
    heartbeat_enabled: bool = True
    heartbeat_path: str = "/api/v1/heartbeat"
    heartbeat_interval_seconds: int = Field(default=20, ge=15, le=30)
    gpu_enabled: bool = True

    @field_validator("saas_base_url")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        return value.strip().rstrip("/")

    @field_validator("telemetry_path")
    @classmethod
    def normalize_telemetry_path(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("PRIVIS_TELEMETRY_PATH cannot be empty")
        return value if value.startswith("/") else "/" + value

    @property
    def effective_collector_id(self) -> str:
        # Never substitute a display label for the SaaS-provisioned collector identity.
        return self.collector_id.strip()

    def validate_live(self):
        missing = [name for name, value in (
            ("PRIVIS_SAAS_BASE_URL", self.saas_base_url),
            ("PRIVIS_API_KEY", self.api_key),
            ("PRIVIS_COLLECTOR_ID", self.effective_collector_id),
        ) if not value.strip()]
        if missing:
            raise ValueError("Missing configuration: " + ", ".join(missing))
        parsed = urlsplit(self.saas_base_url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ValueError("PRIVIS_SAAS_BASE_URL must be a valid http:// or https:// URL")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("PRIVIS_SAAS_BASE_URL must be the origin only (scheme and host, optional port); API paths are configured separately")
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"} and not self.allow_insecure_http:
            raise ValueError(
                "HTTP is disabled by default except loopback. For isolated LAN testing only, set "
                "PRIVIS_ALLOW_INSECURE_HTTP=true. Use HTTPS for normal/production operation."
            )
        if len(self.effective_collector_id) > 128:
            raise ValueError("PRIVIS_COLLECTOR_ID must be 128 characters or fewer")
        if not all(ch.isalnum() or ch in "-_." for ch in self.effective_collector_id):
            raise ValueError("PRIVIS_COLLECTOR_ID may contain only letters, numbers, hyphens, underscores and dots")


def load_settings() -> Settings:
    """Load protected customer config, while allowing environment overrides."""
    path = config_path()
    return Settings(_env_file=path if path.exists() else None)
