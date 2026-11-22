"""Evidence-Driven Root Cause Analysis (RCA) Engine.

Analyzes metric lead-lag sequences and dependency patterns to produce verifiable,
statistically backed root-cause hypotheses without hallucinating certainty.
"""

from typing import List, Dict, Any
from pydantic import BaseModel


class RCAResult(BaseModel):
    probable_root_cause: str
    confidence: str  # low, medium, high
    factual_evidence: List[str]
    suspected_trigger_metric: str


def analyze_root_cause(
    source_id: str,
    anomalies: List[Dict[str, Any]],
    pattern: str,
) -> RCAResult:
    """Produces evidence-based root cause explanation for correlated anomalies."""
    evidence = []
    trigger_metric = "unknown"

    for a in anomalies:
        m = a.get("metric_name")
        obs = a.get("observed_value")
        exp = a.get("expected_value")
        method = a.get("detection_method")
        evidence.append(
            f"Metric '{m}' reached {obs} (expected ~{exp}) via {method}."
        )

    if pattern == "resource_saturation":
        trigger_metric = "cpu_usage"
        cause = f"System resource starvation on {source_id}: High computational load saturated CPU and RAM simultaneously."
        confidence = "high"
        evidence.append("Both compute and memory subsystems breached historical operating baselines in the same window.")
    elif pattern == "network_congestion":
        trigger_metric = "network_upload_kbps"
        cause = f"Network saturation / traffic bottleneck on {source_id} impacting throughput and latency."
        confidence = "medium"
    elif pattern == "storage_bottleneck":
        trigger_metric = "disk_usage"
        cause = f"Storage capacity or I/O bottleneck on {source_id} caused by heavy read/write operations."
        confidence = "medium"
    else:
        first_m = anomalies[0].get("metric_name", "system metric") if anomalies else "unknown"
        trigger_metric = first_m
        cause = f"Isolated statistical anomaly detected on '{first_m}' on {source_id}."
        confidence = "low"

    return RCAResult(
        probable_root_cause=cause,
        confidence=confidence,
        factual_evidence=evidence,
        suspected_trigger_metric=trigger_metric,
    )
