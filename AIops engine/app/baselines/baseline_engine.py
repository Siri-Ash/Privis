"""Statistical Baseline Engine for Privis AIOps.

Maintains per-(tenant, source, metric) normal operating profiles using robust statistics
(Median, MAD, Mean, Std, Percentiles) with explicit cold-start handling.
"""

import math
from typing import List, Optional, Dict
import numpy as np
from pydantic import BaseModel, Field

from app.config import settings


class MetricBaseline(BaseModel):
    """Statistical profile of a single metric on a monitored source."""
    tenant_id: str
    source_id: str
    metric_name: str
    sample_count: int
    is_provisional: bool = False  # True during cold-start when sample_count < MIN_SAMPLES
    median: float
    mad: float  # Median Absolute Deviation
    mean: float
    std: float
    min_val: float
    max_val: float
    p25: float
    p75: float
    p95: float


def compute_baseline(
    tenant_id: str,
    source_id: str,
    metric_name: str,
    historical_values: List[float],
) -> Optional[MetricBaseline]:
    """Computes robust statistical baseline from a series of historical float observations.
    
    If historical values are insufficient (< BASELINE_MIN_SAMPLES), marks as provisional.
    """
    clean_vals = [float(v) for v in historical_values if not math.isnan(v) and not math.isinf(v)]
    if not clean_vals:
        return None

    count = len(clean_vals)
    arr = np.array(clean_vals, dtype=np.float64)

    med = float(np.median(arr))
    # Median Absolute Deviation (MAD)
    abs_deviations = np.abs(arr - med)
    mad = float(np.median(abs_deviations))

    # Fallback if all values are identical (MAD == 0)
    if mad == 0.0:
        mad = 0.001

    mean_val = float(np.mean(arr))
    std_val = float(np.std(arr))
    if std_val == 0.0:
        std_val = 0.001

    p25 = float(np.percentile(arr, 25))
    p75 = float(np.percentile(arr, 75))
    p95 = float(np.percentile(arr, 95))

    is_provisional = count < settings.BASELINE_MIN_SAMPLES

    return MetricBaseline(
        tenant_id=tenant_id,
        source_id=source_id,
        metric_name=metric_name,
        sample_count=count,
        is_provisional=is_provisional,
        median=round(med, 3),
        mad=round(mad, 3),
        mean=round(mean_val, 3),
        std=round(std_val, 3),
        min_val=round(float(np.min(arr)), 3),
        max_val=round(float(np.max(arr)), 3),
        p25=round(p25, 3),
        p75=round(p75, 3),
        p95=round(p95, 3),
    )
