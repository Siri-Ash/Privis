"""Coordinates all anomaly detectors for a normalized telemetry event."""

from typing import List, Dict, Any, Optional
from app.preprocessing.normalizer import NormalizedTelemetry
from app.baselines.baseline_engine import compute_baseline, MetricBaseline
from app.detection.detector_interface import DetectionResult
from app.detection.robust_zscore import RobustZScoreDetector
from app.detection.ewma_detector import EWMADetector
from app.detection.isolation_forest import MultivariateIsolationForestDetector


class DetectionCoordinator:
    def __init__(self):
        self.zscore_detector = RobustZScoreDetector()
        self.ewma_detector = EWMADetector()
        self.iso_detector = MultivariateIsolationForestDetector()

    def evaluate_event(
        self,
        event: NormalizedTelemetry,
        history: List[NormalizedTelemetry],
    ) -> List[DetectionResult]:
        """Runs the 3 complementary detection algorithms against the event."""
        results: List[DetectionResult] = []

        # 1. Univariate Detectors (Robust Z-Score & EWMA) per metric
        for metric_name, val in event.features.items():
            # Extract historical series for this metric
            hist_series = [
                h.features[metric_name]
                for h in history
                if metric_name in h.features
            ]

            baseline = compute_baseline(
                tenant_id=event.tenant_id,
                source_id=event.source_id,
                metric_name=metric_name,
                historical_values=hist_series,
            )

            # A. Robust Z-score evaluation (Sudden spikes / drops)
            z_res = self.zscore_detector.detect(
                metric_name=metric_name,
                observed_value=val,
                baseline=baseline,
            )
            if z_res and z_res.is_anomaly:
                results.append(z_res)

            # B. EWMA evaluation (Gradual trend / sustained drift)
            if hist_series:
                ewma_res = self.ewma_detector.detect(
                    metric_name=metric_name,
                    observed_value=val,
                    historical_series=hist_series,
                )
                if ewma_res and ewma_res.is_anomaly:
                    results.append(ewma_res)

        # 2. Multivariate Isolation Forest evaluation
        if len(history) >= 8 and len(event.features) >= 2:
            hist_matrices = [h.features for h in history if len(h.features) >= 2]
            iso_res = self.iso_detector.detect(
                current_features=event.features,
                historical_feature_matrix=hist_matrices,
            )
            if iso_res and iso_res.is_anomaly:
                results.append(iso_res)

        return results
