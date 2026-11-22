"""Abstract interface for all anomaly detection algorithms."""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from pydantic import BaseModel


class DetectionResult(BaseModel):
    """Output of a single anomaly detector evaluation."""
    is_anomaly: bool
    detection_method: str
    metric_name: str
    observed_value: float
    expected_value: Optional[float] = None
    anomaly_score: float  # Absolute or calibrated score
    threshold: float
    severity: str  # info, low, medium, high, critical
    evidence: Dict[str, Any]


class BaseDetector(ABC):
    """Abstract base class for anomaly detectors."""

    @abstractmethod
    def detect(self, **kwargs) -> Optional[DetectionResult]:
        pass
