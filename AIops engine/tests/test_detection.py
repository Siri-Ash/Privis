"""Unit tests for the 3 anomaly detectors (Robust Z-Score, EWMA, Isolation Forest)."""

import sys
import os
from datetime import datetime, timezone
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.preprocessing.normalizer import NormalizedTelemetry
from app.detection.robust_zscore import RobustZScoreDetector
from app.detection.ewma_detector import EWMADetector
from app.detection.isolation_forest import MultivariateIsolationForestDetector
from app.detection.detection_coordinator import DetectionCoordinator
from app.baselines.baseline_engine import compute_baseline


def test_detection_suite():
    print("=" * 65)
    print("TEST: ML & STATISTICAL ANOMALY DETECTION SUITE")
    print("=" * 65)

    # 1. Test Robust Z-Score Spike
    print("\n[TEST 1] Robust Z-Score Spike Detection...")
    baseline = compute_baseline(
        tenant_id="tenant-fk-1",
        source_id="server-blr-checkout-01",
        metric_name="cpu_usage",
        historical_values=[35.0, 38.0, 40.0, 42.0, 39.0, 41.0, 37.0, 40.0],
    )
    detector_z = RobustZScoreDetector()

    # Normal reading (41%) should NOT be an anomaly
    normal_res = detector_z.detect("cpu_usage", 41.0, baseline)
    assert normal_res is None or not normal_res.is_anomaly
    print(" -> Normal reading (41.0%) ignored.")

    # Spike reading (98%) MUST be detected as an anomaly
    spike_res = detector_z.detect("cpu_usage", 98.0, baseline)
    assert spike_res is not None and spike_res.is_anomaly
    assert spike_res.severity in ("high", "critical")
    print(f" -> [PASS] CPU spike (98.0%) detected! Score: {spike_res.anomaly_score}, Severity: {spike_res.severity}")

    # 2. Test EWMA Gradual Drift
    print("\n[TEST 2] EWMA Gradual Drift Detection...")
    ewma_detector = EWMADetector(alpha=0.3, std_multiplier=2.0)
    history_drift = [40.0, 45.0, 52.0, 60.0, 68.0, 75.0, 82.0]
    drift_res = ewma_detector.detect("memory_usage", 92.0, history_drift)
    assert drift_res is not None and drift_res.is_anomaly
    print(f" -> [PASS] Sustained upward memory drift detected! Deviation: {drift_res.evidence['deviation_from_trend']}")

    # 3. Test Multivariate Isolation Forest
    print("\n[TEST 3] Multivariate Isolation Forest...")
    iso_detector = MultivariateIsolationForestDetector(contamination=0.1)
    # Historical normal operation (low CPU, low RAM, low disk write)
    hist_matrix = [
        {"cpu_usage": 30.0 + i, "memory_usage": 40.0 + i, "disk_write_mbps": 10.0 + i}
        for i in range(15)
    ]
    # Abnormal combination (All 3 simultaneously elevated)
    abnormal_combo = {"cpu_usage": 92.0, "memory_usage": 95.0, "disk_write_mbps": 120.0}
    iso_res = iso_detector.detect(abnormal_combo, hist_matrix)
    assert iso_res is not None and iso_res.is_anomaly
    print(f" -> [PASS] Multivariate anomaly combination detected! Anomaly score: {iso_res.anomaly_score}")

    print("\nALL ANOMALY DETECTION TESTS PASSED SUCCESSFULLY!")
    print("=" * 65)


if __name__ == "__main__":
    test_detection_suite()
