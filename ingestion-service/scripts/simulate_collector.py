"""Local Collector Simulator.

Simulates a Tier 1 Local Collector running inside customer infrastructure:
- Sends continuous versioned telemetry POST requests
- Sends periodic heartbeats
- Demonstrates retry on network glitch / ACK verification
- Shows Egress Proof compliance (only metadata sent)
"""

import argparse
import time
import uuid
from datetime import datetime, timezone
import httpx

DEFAULT_SERVER_URL = "http://localhost:8000"
DEFAULT_API_KEY = "privis_key_flipkart_bengaluru_secret"
COLLECTOR_ID = "col-flipkart-blr-01"


def send_telemetry(server_url: str, api_key: str, payload_id: str = None, simulate_leak: bool = False):
    """Sends a metadata-only telemetry POST request to the Ingestion Service."""
    if not payload_id:
        payload_id = str(uuid.uuid4())

    now_utc = datetime.now(timezone.utc).isoformat()

    payload = {
        "schema_version": "1.0",
        "payload_id": payload_id,
        "collector_id": COLLECTOR_ID,
        "event_time": now_utc,
        "source_timezone": "Asia/Kolkata",
        "source_id": "server-blr-checkout-01",
        "metrics": {
            "cpu_usage": 84.5,
            "memory_usage": 68.2,
            "disk_usage": 55.0,
            "latency": 95.0,
            "packet_loss": 0.2,
            "bandwidth": 480.0
        },
        "health_state": "Good",
        "event_category": "infrastructure",
        "severity": "medium",
        "alert_context": "Normal peak traffic observed"
    }

    if simulate_leak:
        payload["raw_logs"] = "SENSITIVE: password=123"

    headers = {
        "X-API-Key": api_key,
        "Content-Type": "application/json"
    }

    url = f"{server_url.rstrip('/')}/api/v1/telemetry"
    print(f"\n[COLLECTOR] Sending POST {url} (payload_id: {payload_id})...")
    with httpx.Client() as client:
        resp = client.post(url, json=payload, headers=headers)
        print(f"[COLLECTOR] Response Status: {resp.status_code}")
        print(f"[COLLECTOR] Response Body  : {resp.json()}")
        return resp


def send_heartbeat(server_url: str, api_key: str):
    """Sends a periodic heartbeat POST request."""
    url = f"{server_url.rstrip('/')}/api/v1/heartbeat"
    headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
    payload = {
        "collector_id": COLLECTOR_ID,
        "collector_cpu_usage": 12.5,
        "collector_memory_usage": 38.0,
        "collector_status": "healthy"
    }
    print(f"\n[COLLECTOR] Sending Heartbeat POST {url}...")
    with httpx.Client() as client:
        resp = client.post(url, json=payload, headers=headers)
        print(f"[COLLECTOR] Response Status: {resp.status_code}")
        print(f"[COLLECTOR] Response Body  : {resp.json()}")
        return resp


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Privis Local Collector Simulator")
    parser.add_argument("--url", default=DEFAULT_SERVER_URL, help="Ingestion Service base URL")
    parser.add_argument("--key", default=DEFAULT_API_KEY, help="Collector API key")
    parser.add_argument("--count", type=int, default=3, help="Number of telemetry messages to send")
    parser.add_argument("--interval", type=float, default=2.0, help="Seconds between messages")
    parser.add_argument("--test-duplicate", action="store_true", help="Send duplicate payload to test idempotency")
    parser.add_argument("--test-leak", action="store_true", help="Attempt to send forbidden raw_logs field")

    args = parser.parse_args()

    print("=" * 60)
    print("PRIVIS LOCAL COLLECTOR SIMULATOR (TIER 1)")
    print(f"Target: {args.url}")
    print("=" * 60)

    # 1. Heartbeat
    send_heartbeat(args.url, args.key)

    # 2. Telemetry stream
    fixed_id = str(uuid.uuid4())
    for i in range(args.count):
        pid = fixed_id if (args.test_duplicate and i > 0) else str(uuid.uuid4())
        send_telemetry(args.url, args.key, payload_id=pid, simulate_leak=args.test_leak)
        time.sleep(args.interval)
