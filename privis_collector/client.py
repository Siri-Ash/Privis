from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import httpx
from .config import Settings

class SaaSAPIError(RuntimeError):
    def __init__(self, status_code: int, message: str, retry_after: float | None = None):
        super().__init__(f"SaaS returned HTTP {status_code}: {message}")
        self.status_code = status_code
        self.retry_after = retry_after

class SaaSClient:
    def __init__(self, settings: Settings, transport=None):
        settings.validate_live()
        self.settings = settings
        self.client = httpx.Client(
            base_url=settings.saas_base_url,
            timeout=settings.request_timeout_seconds,
            verify=settings.tls_verify,
            transport=transport,
            headers={
                "X-API-Key": settings.api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Schema-Version": settings.schema_version,
                "User-Agent": "PRIVIS-Local-Collector/3.1.0",
            },
        )

    def close(self):
        self.client.close()

    @staticmethod
    def _retry_after(response: httpx.Response) -> float | None:
        value = response.headers.get("Retry-After")
        if not value:
            return None
        try:
            return max(0.0, float(value))
        except ValueError:
            try:
                dt = parsedate_to_datetime(value)
                return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
            except Exception:
                return None

    def _post(self, path: str, body: dict):
        try:
            response = self.client.post(path, json=body)
        except httpx.HTTPError:
            raise
        if response.status_code >= 400:
            try:
                detail = response.json()
            except Exception:
                detail = response.text[:500]
            raise SaaSAPIError(response.status_code, str(detail), self._retry_after(response))
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise RuntimeError("SaaS response was not valid JSON") from exc

    def send_telemetry(self, event: dict):
        # SaaS OpenAPI defines one raw telemetry object per request.
        return self._post(self.settings.telemetry_path, event)

    def send_heartbeat(self, body: dict):
        return self._post(self.settings.heartbeat_path, body)

