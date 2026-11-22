"""Exponentially Weighted Moving Average (EWMA) Anomaly Detector.

Detects gradual drifts, persistent shifts, and sustained departures from normal operating trends.
Formula:
    S_t = alpha * X_t + (1 - alpha) * S_{t-1}
"""

from typing import List, Optional
import numpy as np

from app.detection.detector_interface import BaseDetector, DetectionResult
from app.config import settings


class EWMADetector(BaseDetector):
    def __init__(self, alpha: float = None, std_multiplier: float = None):
        self.alpha = alpha or settings.EWMA_ALPHA
        self.std_multiplier = std_multiplier or settings.EWMA_STD_THRESHOLD

    def detect(
        self,
        metric_name: str,
        observed_value: float,
        historical_series: List[float],
    ) -> Optional[DetectionResult]:
        """Evaluates whether the observed reading constitutes a sustained or drift anomaly."""
        clean_hist = [float(v) for v in historical_series if v is not None]
        if len(clean_hist) < 4:
            return None  # Insufficient history for trend analysis

        # Compute EWMA series across history
        s = clean_hist[0]
        for val in clean_hist[1:]:
            s = self.alpha * val + (1.0 - self.alpha) * s

        # Estimate rolling standard deviation of errors
        diffs = [abs(clean_hist[i] - clean_hist[i - 1]) for i in range(1, len(clean_hist))]
        sigma = float(np.std(diffs)) if len(diffs) > 1 else 1.0
        if sigma < 1e-4:
            sigma = 1.0

        current_diff = abs(observed_value - s)
        threshold = self.std_multiplier * sigma

        if current_diff >= threshold:
            ratio = current_diff / threshold
            if ratio >= 2.5:
                severity = "critical"
            elif ratio >= 1.8:
                severity = "high"
            elif ratio >= 1.2:
                severity = "medium"
            else:
                severity = "low"

            return DetectionResult(
                is_anomaly=True,
                detection_method="ewma",
                metric_name=metric_name,
                observed_value=round(observed_value, 2),
                expected_value=round(s, 2),
                anomaly_score=round(current_diff / sigma, 2),
                threshold=round(self.std_multiplier, 2),
                severity=severity,
                evidence={
                    "type": "sustained_drift",
                    "smoothed_expected": round(s, 2),
                    "deviation_from_trend": round(current_diff, 2),
                    "trend_sigma": round(sigma, 2),
                    "history_window_size": len(clean_hist),
                },
            )

        return None
