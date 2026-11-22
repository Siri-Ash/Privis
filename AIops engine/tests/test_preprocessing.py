"""Unit tests for telemetry preprocessing and normalization."""

import sys
import os
from datetime import datetime, timezone
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.preprocessing.normalizer import normalize_event


def test_normalization():
    print("=" * 65)
    print("TEST: PREPROCESSING & FEATURE EXTRACTION")
    print("=" * 65)

    # 1. Test V1.0 Flat Metrics
    v1_raw = {
        "id": 101,
        "tenant_id": "tenant-fk-1",
        "collector_id": "col-fk-blr-1",
        "source_id": "server-blr-checkout-01",
        "event_time": datetime.now(timezone.utc),
        "schema_version": "1.0",
        "health_state": "Good",
        "event_category": "infrastructure",
        "severity": "low",
        "metrics": {
            "cpu_usage": 45.5,
            "memory_usage": 62.0,
            "disk_usage": 50.0,
            "latency": 35.0,
            "bad_val": float("nan"),
        }
    }
    norm_v1 = normalize_event(v1_raw)
    assert norm_v1.features["cpu_usage"] == 45.5
    assert norm_v1.features["memory_usage"] == 62.0
    assert "bad_val" not in norm_v1.features  # NaN dropped
    print(" -> [PASS] V1.0 flat metrics normalized and sanitized.")

    # 2. Test V2.0 Hardware Checklist
    v2_raw = {
        "id": 102,
        "tenant_id": "tenant-fk-1",
        "collector_id": "col-fk-blr-1",
        "source_id": "server-blr-checkout-01",
        "event_time": datetime.now(timezone.utc),
        "schema_version": "2.0",
        "health_state": "Fair",
        "event_category": "infrastructure",
        "severity": "medium",
        "metrics": {
            "checklist": {
                "cpu": {"overall_usage": 88.5, "temperature": 65.0, "core_count": 16},
                "ram": {"usage_percent": 79.2, "used_mb": 12800.0, "total_mb": 16384.0},
                "disks": [{"drive_name": "C:", "usage_percent": 68.0, "read_speed_mbps": 85.0}],
                "network": [{"interface": "eth0", "download_speed_kbps": 45000.0, "upload_speed_kbps": 12000.0}],
                "gpu": [{"gpu_name": "RTX 3080", "utilization_percent": 55.0, "temperature": 70.0}],
                "processes": [{"name": "java", "cpu_percent": 42.0}, {"name": "postgres", "cpu_percent": 25.0}],
            },
            "logs": {"mode": "client_encrypted", "ciphertext": "abc123encrypted=="}
        }
    }
    norm_v2 = normalize_event(v2_raw)
    assert norm_v2.features["cpu_usage"] == 88.5
    assert norm_v2.features["cpu_temperature"] == 65.0
    assert norm_v2.features["memory_usage"] == 79.2
    assert norm_v2.features["disk_usage"] == 68.0
    assert norm_v2.features["gpu_usage"] == 55.0
    assert norm_v2.features["top_process_cpu"] == 42.0
    assert norm_v2.encrypted_logs_present is True
    print(" -> [PASS] V2.0 hardware checklist extracted into clean scalar feature vector.")

    print("\nALL PREPROCESSING TESTS COMPLETED SUCCESSFULLY!")
    print("=" * 65)


if __name__ == "__main__":
    test_normalization()
