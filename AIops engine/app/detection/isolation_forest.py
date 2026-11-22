"""Multivariate Anomaly Detection using Scikit-Learn's Isolation Forest.

Detects unusual combinations of multiple metrics simultaneously (e.g., high CPU paired
with elevated memory and heavy disk activity) where no single metric breaches threshold in isolation.
"""

from typing import List, Dict, Optional, Tuple
import numpy as np
from sklearn.ensemble import IsolationForest

from app.detection.detector_interface import BaseDetector, DetectionResult
from app.config import settings


class MultivariateIsolationForestDetector(BaseDetector):
    def __init__(self, contamination: float = None):
        self.contamination = contamination or settings.ISOLATION_FOREST_CONTAMINATION

    def detect(
        self,
        current_features: Dict[str, float],
        historical_feature_matrix: List[Dict[str, float]],
        target_features: Optional[List[str]] = None,
    ) -> Optional[DetectionResult]:
        """Fits an Isolation Forest on real historical feature vectors and scores the current reading."""
        # Determine shared numeric feature keys
        if target_features:
            keys = [k for k in target_features if k in current_features]
        else:
            common = set(current_features.keys())
            for h in historical_feature_matrix:
                common = common.intersection(h.keys())
            keys = sorted(list(common))

        # Need at least 2 metrics to be multivariate
        if len(keys) < 2:
            return None

        # Build historical matrix
        X_hist = []
        for h in historical_feature_matrix:
            if all(k in h for k in keys):
                X_hist.append([float(h[k]) for k in keys])

        # Require minimum training samples
        if len(X_hist) < 8:
            return None

        X_train = np.array(X_hist, dtype=np.float64)
        current_vec = np.array([[float(current_features[k]) for k in keys]], dtype=np.float64)

        try:
            iso = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=50,
            )
            iso.fit(X_train)

            pred = iso.predict(current_vec)[0]  # -1 for anomaly, 1 for normal
            decision_score = float(iso.decision_function(current_vec)[0])

            if pred == -1 or decision_score < 0.0:
                # Lower decision score = more abnormal
                abs_score = round(abs(decision_score) * 10.0, 2)
                severity = "high" if abs_score > 2.0 else "medium"

                return DetectionResult(
                    is_anomaly=True,
                    detection_method="isolation_forest",
                    metric_name="multivariate_cluster",
                    observed_value=abs_score,
                    expected_value=0.0,
                    anomaly_score=abs_score,
                    threshold=0.0,
                    severity=severity,
                    evidence={
                        "type": "multivariate_outlier",
                        "analyzed_features": keys,
                        "feature_values": {k: current_features[k] for k in keys},
                        "training_sample_count": len(X_hist),
                        "decision_score": decision_score,
                    },
                )
        except Exception:
            return None

        return None
