"""Robust Z-Score Anomaly Detector using Median and Median Absolute Deviation (MAD).

Detects sudden spikes and sudden drops compared to historical operating baselines.
Formula:
    Robust Z = 0.6745 * (Observed - Median) / max(MAD, 1e-4)
"""

import math
from typing import Optional
from app.baselines.baseline_engine import MetricBaseline
from app.detection.detector_interface import BaseDetector, DetectionResult
from app.config import settings


class RobustZScoreDetector(BaseDetector):
    def __init__(self, threshold: float = None):
        self.threshold = threshold or settings.ROBUST_ZSCORE_THRESHOLD

    def detect(
        self,
        metric_name: str,
        observed_value: float,
        baseline: Optional[MetricBaseline],
    ) -> Optional[DetectionResult]:
        """Evaluates whether an observed metric value deviates significantly from baseline."""
        if baseline is None:
            # Cold-start with zero history: provisional static threshold for common usage metrics
            if "usage" in metric_name and observed_value >= 90.0:
                return DetectionResult(
                    is_anomaly=True,
                    detection_method="robust_zscore_coldstart",
                    metric_name=metric_name,
                    observed_value=observed_value,
                    expected_value=50.0,
                    anomaly_score=4.0,
                    threshold=3.0,
                    severity="high" if observed_value >= 95.0 else "medium",
                    evidence={
                        "reason": "Cold-start breach: value exceeded provisional threshold without history.",
                        "provisional": True,
                    },
                )
            return None

        # Check if provisional (low sample count)
        if baseline.is_provisional:
            if "usage" in metric_name and observed_value >= 88.0:
                return DetectionResult(
                    is_anomaly=True,
                    detection_method="robust_zscore",
                    metric_name=metric_name,
                    observed_value=observed_value,
                    expected_value=baseline.median,
                    anomaly_score=3.5,
                    threshold=self.threshold,
                    severity="medium",
                    evidence={
                        "reason": f"Provisional threshold exceeded during warm-up ({baseline.sample_count} samples)",
                        "baseline_median": baseline.median,
                    },
                )

        # Standard Robust Z-score computation
        mad = baseline.mad if baseline.mad > 1e-4 else 1e-4
        diff = observed_value - baseline.median
        score = 0.6745 * diff / mad
        abs_score = abs(score)

        if abs_score >= self.threshold:
            # Determine severity based on deviation magnitude
            if abs_score >= self.threshold * 2.5:
                severity = "critical"
            elif abs_score >= self.threshold * 1.8:
                severity = "high"
            elif abs_score >= self.threshold * 1.2:
                severity = "medium"
            else:
                severity = "low"

            direction = "spike" if diff > 0 else "drop"

            return DetectionResult(
                is_anomaly=True,
                detection_method="robust_zscore",
                metric_name=metric_name,
                observed_value=round(observed_value, 2),
                expected_value=round(baseline.median, 2),
                anomaly_score=round(score, 2),
                threshold=self.threshold,
                severity=severity,
                evidence={
                    "direction": direction,
                    "deviation": round(diff, 2),
                    "baseline_median": baseline.median,
                    "baseline_mad": baseline.mad,
                    "baseline_mean": baseline.mean,
                    "sample_count": baseline.sample_count,
                },
            )

        return None
