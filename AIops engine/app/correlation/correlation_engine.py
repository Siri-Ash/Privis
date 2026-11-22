"""Event Correlation Engine for Privis AIOps.

Reduces alert noise by clustering related anomalies occurring within temporal windows
and matching cascading infrastructure failure patterns.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional
from pydantic import BaseModel

from app.detection.detector_interface import DetectionResult
from app.config import settings


class CorrelatedAnomalyGroup(BaseModel):
    """Group of temporally and topologically related anomalies."""
    tenant_id: str
    primary_source_id: str
    event_ids: List[int]
    anomalies: List[Dict[str, Any]]
    window_start: datetime
    window_end: datetime
    suggested_title: str
    suggested_severity: str
    correlation_pattern: str  # resource_saturation, network_congestion, storage_bottleneck, general_anomaly


def correlate_anomalies(
    tenant_id: str,
    source_id: str,
    event_id: int,
    detected_anomalies: List[DetectionResult],
    event_time: datetime,
) -> Optional[CorrelatedAnomalyGroup]:
    """Correlates anomalies detected on a source into a unified incident cluster."""
    if not detected_anomalies:
        return None

    metric_names = {a.metric_name for a in detected_anomalies}
    severities = [a.severity for a in detected_anomalies]

    # Pattern recognition
    if ("cpu_usage" in metric_names and "memory_usage" in metric_names) or "multivariate_cluster" in metric_names:
        pattern = "resource_saturation"
        title = f"High Resource Saturation on {source_id}"
    elif "network_download_kbps" in metric_names or "network_upload_kbps" in metric_names or "latency" in metric_names:
        pattern = "network_congestion"
        title = f"Network Congestion / High Latency on {source_id}"
    elif "disk_usage" in metric_names or "disk_write_mbps" in metric_names:
        pattern = "storage_bottleneck"
        title = f"Disk I/O Pressure / Storage Bottleneck on {source_id}"
    else:
        primary_metric = list(metric_names)[0]
        pattern = "metric_breach"
        title = f"Abnormal {primary_metric} detected on {source_id}"

    # Overall severity = highest severity among member anomalies
    priority_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    max_sev = max(severities, key=lambda s: priority_order.get(s, 0))

    serialized_anomalies = [
        {
            "metric_name": a.metric_name,
            "observed_value": a.observed_value,
            "expected_value": a.expected_value,
            "anomaly_score": a.anomaly_score,
            "severity": a.severity,
            "detection_method": a.detection_method,
            "evidence": a.evidence,
        }
        for a in detected_anomalies
    ]

    return CorrelatedAnomalyGroup(
        tenant_id=tenant_id,
        primary_source_id=source_id,
        event_ids=[event_id],
        anomalies=serialized_anomalies,
        window_start=event_time - timedelta(minutes=settings.CORRELATION_TIME_WINDOW_MINUTES),
        window_end=event_time,
        suggested_title=title,
        suggested_severity=max_sev,
        correlation_pattern=pattern,
    )
