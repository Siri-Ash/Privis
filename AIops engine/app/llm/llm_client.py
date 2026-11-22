"""LLM Client supporting multiple providers with zero-failure fallback.

Supported providers (set LLM_PROVIDER in .env):
  mock    — Deterministic expert rule engine (default, no API key needed)
  gemini  — Google Gemini API (set LLM_API_KEY to your Gemini key)
  ollama  — Local Ollama server (set LLM_API_BASE, default http://localhost:11434)
  openai  — OpenAI-compatible API (set LLM_API_KEY and optionally LLM_API_BASE)
"""

import json
import logging
from typing import Dict, Any

import httpx

from app.config import settings
from app.llm.response_schemas import LLMRecommendationOutput

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Expert Rule Reasoning Engine (deterministic fallback)
# ---------------------------------------------------------------------------

def generate_expert_rule_reasoning(incident_data: Dict[str, Any]) -> LLMRecommendationOutput:
    """Deterministic, high-quality expert reasoning engine (fallback & offline mode)."""
    title = incident_data.get("incident_title", "System Incident")
    sources = incident_data.get("affected_sources", ["unknown"])
    anomalies = incident_data.get("anomalies", [])
    src_str = ", ".join(sources) if isinstance(sources, list) else str(sources)

    evidence_bullets: list[str] = []
    actions: list[str] = []
    investigations: list[str] = []

    # Normalize metric name lookups — handle both str and dict anomaly entries
    def metric_name(a: Any) -> str:
        if isinstance(a, dict):
            return a.get("metric_name", "")
        return str(getattr(a, "metric_name", ""))

    has_cpu = any(metric_name(a) == "cpu_usage" for a in anomalies)
    has_ram = any(metric_name(a) in ("memory_usage", "ram_usage") for a in anomalies)
    has_disk = any("disk" in metric_name(a) for a in anomalies)
    has_net = any(
        "network" in metric_name(a) or "latency" in metric_name(a) or "bandwidth" in metric_name(a)
        for a in anomalies
    )
    has_temp = any("temp" in metric_name(a) or "thermal" in metric_name(a) for a in anomalies)

    for a in anomalies:
        m = a.get("metric_name") if isinstance(a, dict) else getattr(a, "metric_name", "unknown")
        obs = a.get("observed_value") if isinstance(a, dict) else getattr(a, "observed_value", "?")
        exp = (a.get("expected_value") if isinstance(a, dict) else getattr(a, "expected_value", "baseline")) or "baseline"
        evidence_bullets.append(f"Metric '{m}' observed at {obs} (baseline: ~{exp}).")

    # --- Branched reasoning based on detected anomaly pattern ---
    if has_cpu and has_ram and has_temp:
        summary = f"Critical thermal + compute saturation on {src_str}"
        what_happened = (
            f"Host {src_str} experienced simultaneous CPU overload, memory exhaustion, and thermal stress. "
            f"This triple-fault pattern indicates severe workload spike or hardware-level resource contention."
        )
        probable_cause = (
            "Runaway process or unthrottled workload spike causing CPU, RAM, and thermal co-saturation. "
            "Possible causes: unoptimized batch job, memory leak in application, or cooling system failure."
        )
        confidence = "high"
        actions = [
            f"Immediately check top CPU/memory consumers on {src_str} using `top`, `htop`, or `psutil`.",
            "Kill or throttle the runaway process to restore system stability.",
            "Verify thermal management: check fan speeds, ambient temperature, and thermal paste condition.",
            "Scale out horizontally or restart the affected service with resource limits (CPU/memory cgroups).",
        ]
        investigations = [
            "Review application deployment history for recent changes in the last 2 hours.",
            "Inspect GC pause logs and heap memory allocation trends.",
            "Check if scheduled batch jobs (cron, Celery beat) overlapped unexpectedly.",
            "Analyze whether thermal throttling degraded CPU clock speeds before CPU usage peaked.",
        ]

    elif has_cpu and has_ram:
        summary = f"Simultaneous compute and memory saturation on {src_str}"
        what_happened = (
            f"Host {src_str} experienced an abrupt surge in both CPU utilization and memory consumption, "
            f"exceeding established historical operating baselines. This dual-resource exhaustion is a "
            f"strong indicator of application-level runaway behavior."
        )
        probable_cause = (
            "Computational runaway process or application thread/memory leak causing cascading subsystem exhaustion. "
            "Common triggers: unbounded request queues, recursive computation, OOM killer avoidance loops."
        )
        confidence = "high"
        actions = [
            f"Check top resource consumers on {src_str} using `psutil`, `top`, or `htop`.",
            "Scale horizontal capacity or restart runaway worker pods/processes.",
            "Inspect recent application deployments or database query spikes.",
            "Apply memory and CPU request limits on the affected service if running in containers.",
        ]
        investigations = [
            "Review application exception logs during the incident window.",
            "Inspect GC (Garbage Collection) pause times and heap memory allocations.",
            "Check thread pool saturation and connection pool exhaustion metrics.",
            "Compare request rate / queue depth against the incident timestamp.",
        ]

    elif has_cpu:
        summary = f"CPU utilization spike on {src_str}"
        what_happened = (
            f"CPU usage on {src_str} spiked significantly beyond the operational baseline. "
            f"Memory remained stable, suggesting a compute-bound workload rather than a memory leak."
        )
        probable_cause = "CPU-bound computation spike: cryptographic workload, unoptimized algorithm, or single-threaded bottleneck."
        confidence = "high"
        actions = [
            f"Profile CPU-intensive processes on {src_str} using `perf`, `py-spy`, or `VisualVM`.",
            "Identify and throttle or reschedule the offending job.",
            "Review recent code changes for algorithmic regressions (e.g., O(n²) loops).",
        ]
        investigations = [
            "Check if TLS/encryption offloading is misconfigured and running on CPU.",
            "Review database index usage — full table scans cause CPU spikes.",
        ]

    elif has_ram:
        summary = f"Memory pressure / potential leak on {src_str}"
        what_happened = (
            f"RAM consumption on {src_str} climbed significantly above the established baseline. "
            f"Gradual drift suggests a memory leak rather than a one-time burst."
        )
        probable_cause = "Memory leak in application code, unfreed object references, or excessive caching without eviction policy."
        confidence = "high"
        actions = [
            f"Profile memory allocations on {src_str} using `memory_profiler`, `Valgrind`, or heap dumps.",
            "Restart the affected service to restore immediate availability.",
            "Implement or tune cache eviction policies (LRU, TTL-based).",
        ]
        investigations = [
            "Review recent code changes for missing object deallocation or unclosed resources.",
            "Check Redis/Memcached memory usage if used as an application cache layer.",
        ]

    elif has_net:
        summary = f"Network traffic congestion / packet transfer anomaly on {src_str}"
        what_happened = (
            f"High network bandwidth utilization or latency spikes observed on {src_str}. "
            f"Packet rates or transfer volumes exceeded the operational baseline."
        )
        probable_cause = "Egress/ingress burst traffic, saturated NIC buffer queues, or misconfigured load balancer."
        confidence = "medium"
        actions = [
            f"Analyze active network connections and socket states on {src_str} using `ss -s` or `netstat`.",
            "Inspect bandwidth throttles and ingress rate-limiting policies.",
            "Check upstream and downstream services for connection pool saturation.",
        ]
        investigations = [
            "Check downstream microservice health and response time percentiles.",
            "Inspect CDN or reverse proxy configurations for traffic routing anomalies.",
        ]

    elif has_disk:
        summary = f"Storage subsystem I/O pressure on {src_str}"
        what_happened = (
            f"Heavy disk write/read throughput or high storage utilization detected on {src_str}. "
            f"I/O wait times or disk capacity are approaching critical thresholds."
        )
        probable_cause = "Large database write batch, uncompressed logging burst, or disk space exhaustion triggering slow path I/O."
        confidence = "medium"
        actions = [
            f"Inspect disk utilization and free storage blocks on {src_str} with `df -h` and `iostat`.",
            "Rotate or truncate oversized log files and verify temp directories.",
            "Move write-heavy workloads to dedicated storage volumes.",
        ]
        investigations = [
            "Review database commit volume and write-ahead log (WAL) retention settings.",
            "Check for backup jobs or ETL pipelines running during the incident window.",
        ]

    else:
        summary = f"Statistical operational anomaly on {src_str}"
        what_happened = (
            f"One or more system telemetry readings on {src_str} departed from the historical operational baseline. "
            f"The pattern does not match a single known root cause signature."
        )
        probable_cause = incident_data.get("probable_root_cause") or "Unusual transient system activity requiring further investigation."
        confidence = "medium"
        actions = [
            f"Monitor {src_str} closely for recurring metric spikes over the next 30 minutes.",
            "Verify collector connectivity and system health status.",
            "Compare current readings against weekly baseline trends.",
        ]
        investigations = [
            "Compare against historical weekly operating baselines for seasonal patterns.",
            "Check if external traffic patterns (peak hours, batch windows) explain the deviation.",
        ]

    # Incorporate Cleaned Operational Logs into Evidence and Actions
    cleaned_logs = incident_data.get("cleaned_logs", [])
    if cleaned_logs:
        log_evidence = []
        error_logs = []
        for l in cleaned_logs:
            if isinstance(l, dict):
                lvl = str(l.get("level", "INFO")).upper()
                msg = str(l.get("msg") or l.get("message") or l.get("summary") or l)
                log_evidence.append(f"Log [{lvl}]: {msg}")
                if lvl in ("WARN", "ERROR", "FATAL", "CRITICAL"):
                    error_logs.append(msg)
            elif isinstance(l, str):
                log_evidence.append(f"Log: {l}")
                error_logs.append(l)

        for le in log_evidence[:6]:
            evidence_bullets.append(le)

        if error_logs:
            log_sample = error_logs[0]
            probable_cause += f" Directly correlated with application error log: '{log_sample}'."
            actions.insert(0, f"Investigate log error: '{log_sample[:100]}'")

    return LLMRecommendationOutput(
        incident_summary=summary,
        what_happened=what_happened,
        probable_root_cause=probable_cause,
        confidence=confidence,
        supporting_evidence=evidence_bullets,
        recommended_actions=actions,
        additional_investigation=investigations,
    )


# ---------------------------------------------------------------------------
# Gemini API Provider
# ---------------------------------------------------------------------------

_GEMINI_SYSTEM_PROMPT = """\
You are an expert AIOps Site Reliability Engineer analyzing a production incident.
You will receive:
1. Hardware/system metric anomalies (spikes, drifts, saturation).
2. Cleaned operational logs (sanitized syslogs and application errors).

Synthesize the metric anomalies and the log messages to diagnose the exact root cause and formulate targeted remediation steps.

Return ONLY a valid JSON object (no markdown, no explanation outside JSON) matching exactly this schema:
{
  "incident_summary": "...",
  "what_happened": "...",
  "probable_root_cause": "...",
  "confidence": "low|medium|high",
  "supporting_evidence": ["..."],
  "recommended_actions": ["..."],
  "additional_investigation": ["..."]
}
Be concise but technically precise. Base your analysis on both the metrics and the logs provided.
"""


def _query_gemini(incident_data: Dict[str, Any]) -> LLMRecommendationOutput:
    """Call Google Gemini API for incident analysis."""
    api_key = settings.LLM_API_KEY
    model = settings.LLM_MODEL_NAME or "gemini-2.0-flash"
    base = (settings.LLM_API_BASE or "https://generativelanguage.googleapis.com").rstrip("/")
    url = f"{base}/v1beta/models/{model}:generateContent?key={api_key}"

    user_message = f"Analyze this production incident and return a JSON response:\n\n{json.dumps(incident_data, indent=2)}"

    payload = {
        "system_instruction": {"parts": [{"text": _GEMINI_SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_message}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 1024,
            "responseMimeType": "application/json",
        },
    }

    with httpx.Client(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
        resp = client.post(url, json=payload, headers={"Content-Type": "application/json"})
        resp.raise_for_status()
        body = resp.json()

    # Extract text from Gemini response
    raw_text = body["candidates"][0]["content"]["parts"][0]["text"]
    raw_json = json.loads(raw_text)
    return LLMRecommendationOutput.model_validate(raw_json)


# ---------------------------------------------------------------------------
# OpenAI-Compatible Provider (also works for LM Studio, Together, etc.)
# ---------------------------------------------------------------------------

def _query_openai_compat(incident_data: Dict[str, Any]) -> LLMRecommendationOutput:
    """Call OpenAI-compatible chat completions API."""
    api_key = settings.LLM_API_KEY
    model = settings.LLM_MODEL_NAME or "gpt-4o-mini"
    base = (settings.LLM_API_BASE or "https://api.openai.com").rstrip("/")
    url = f"{base}/v1/chat/completions"

    user_message = f"Analyze this production incident and return ONLY a JSON response:\n\n{json.dumps(incident_data, indent=2)}"

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": _GEMINI_SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ],
        "temperature": 0.2,
        "max_tokens": 1024,
        "response_format": {"type": "json_object"},
    }

    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    with httpx.Client(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
        resp = client.post(url, json=payload, headers=headers)
        resp.raise_for_status()
        body = resp.json()

    raw_text = body["choices"][0]["message"]["content"]
    raw_json = json.loads(raw_text)
    return LLMRecommendationOutput.model_validate(raw_json)


# ---------------------------------------------------------------------------
# Ollama Provider
# ---------------------------------------------------------------------------

def _query_ollama(incident_data: Dict[str, Any]) -> LLMRecommendationOutput:
    """Call local Ollama server."""
    base = (settings.LLM_API_BASE or "http://localhost:11434").rstrip("/")
    url = f"{base}/api/generate"
    model = settings.LLM_MODEL_NAME or "llama3.2"

    prompt = (
        f"{_GEMINI_SYSTEM_PROMPT}\n\n"
        f"Incident data:\n{json.dumps(incident_data, indent=2)}\n\n"
        f"Return ONLY valid JSON:"
    )

    with httpx.Client(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
        resp = client.post(url, json={"model": model, "prompt": prompt, "format": "json", "stream": False})
        resp.raise_for_status()
        raw_json = json.loads(resp.json()["response"])
        return LLMRecommendationOutput.model_validate(raw_json)


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------

def query_llm(incident_data: Dict[str, Any]) -> LLMRecommendationOutput:
    """Query configured LLM provider with automatic zero-downtime fallback to expert reasoning."""
    provider = (settings.LLM_PROVIDER or "mock").lower()

    # Always use deterministic engine if no provider or no API key configured
    if provider == "mock" or (provider != "ollama" and not settings.LLM_API_KEY):
        return generate_expert_rule_reasoning(incident_data)

    provider_fn = {
        "gemini": _query_gemini,
        "openai": _query_openai_compat,
        "openai_compat": _query_openai_compat,
        "ollama": _query_ollama,
    }.get(provider)

    if provider_fn is None:
        logger.warning("Unknown LLM provider '%s', falling back to expert engine.", provider)
        return generate_expert_rule_reasoning(incident_data)

    try:
        logger.info("Querying LLM provider '%s' for incident %s", provider, incident_data.get("incident_id", "?"))
        return provider_fn(incident_data)
    except Exception as exc:
        logger.warning("LLM provider '%s' failed (%s), falling back to expert engine.", provider, exc)
        return generate_expert_rule_reasoning(incident_data)
