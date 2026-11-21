"""Privacy-first log ingestion adapters for files, Docker and Kubernetes.

Raw records are parsed and redacted in process. Only aggregate counters are emitted.
Container adapters are opt-in and require the respective CLI/runtime permissions.
"""
from __future__ import annotations
import glob, json, os, re, shlex, subprocess, time
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .models import TelemetryEvent
from .host_metrics import _source_timezone
from .privacy import sanitize_metrics

# Deliberately broad patterns: conservative redaction is preferred to leaking values.
_REDACTORS = [
    (re.compile(r'(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(cookie\s*[:=]\s*)[^\r\n]+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(set-cookie\s*[:=]\s*)[^\r\n]+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(password|passwd|pwd|token|access_token|refresh_token|client_secret|secret|api[_-]?key|private[_-]?key)(\s*[=:]\s*)(["\']?)[^\s,;"\']+'), r'\1\2[REDACTED]'),
    (re.compile(r'(?i)(https?://)[^:/\s@]+:[^@/\s]+@'), r'\1[REDACTED]@'),
    (re.compile(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', re.I), '[REDACTED_EMAIL]'),
    (re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'), '[REDACTED_IP]'),
    (re.compile(r'\b\d{12,19}\b'), '[REDACTED_NUMBER]'),
]


def redact_record(value: Any) -> Any:
    """Return a recursively redacted copy of structured or textual log data."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if re.search(r'(?i)password|passwd|token|secret|api.?key|authorization|cookie|private.?key', str(key)):
                out[str(key)] = '[REDACTED]'
            else:
                out[str(key)] = redact_record(item)
        return out
    if isinstance(value, list):
        return [redact_record(x) for x in value[:1000]]
    if isinstance(value, str):
        result = value
        for pattern, replacement in _REDACTORS:
            result = pattern.sub(replacement, result)
        return result[:16384]
    return value


def parse_record(line: str) -> dict[str, Any]:
    """Parse JSON, common Nginx/Apache combined access, or classify generic text."""
    raw = line.strip()
    if not raw:
        return {'kind': 'empty'}
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            safe = redact_record(obj)
            level = str(obj.get('level', obj.get('severity', obj.get('log_level', 'info')))).lower()
            message = str(obj.get('message', obj.get('msg', obj.get('event', '')))).lower()
            auth_failure = bool(re.search(r'failed password|authentication failure|invalid user|login failed|unauthorized|forbidden', message))
            return {'kind': 'json', 'record': safe, 'level': 'error' if level in {'fatal','critical','error','err'} else 'warning' if level in {'warn','warning'} else 'info', 'auth_failure': auth_failure}
    except (ValueError, TypeError):
        pass
    # Common/combined access log: status is the first quoted-request-following integer.
    match = re.search(r'"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[^\"]+"\s+(\d{3})\s+(\d+|-)', raw)
    if match:
        return {'kind': 'http_access', 'status': int(match.group(1)), 'bytes': 0 if match.group(2) == '-' else int(match.group(2))}
    low = raw.lower()
    level = 'error' if re.search(r'\b(fatal|critical|error|exception|traceback)\b', low) else 'warning' if re.search(r'\b(warn|warning)\b', low) else 'info'
    auth_failure = bool(re.search(r'failed password|authentication failure|invalid user|login failed|unauthorized|forbidden', low))
    return {'kind': 'text', 'level': level, 'auth_failure': auth_failure, 'redacted': redact_record(raw)}



def redacted_log_metadata(lines: list[str], limit: int = 25) -> dict[str, Any]:
    """Produce the SaaS-approved redacted_metadata envelope without exporting log text."""
    events = []
    for line in lines:
        parsed = parse_record(line)
        if parsed.get("kind") == "empty":
            continue
        if parsed.get("kind") == "http_access":
            status = int(parsed.get("status", 0))
            severity = "error" if status >= 500 else "warning" if status >= 400 else "info"
            event_type = "http_access"
            summary = "HTTP server error response observed" if status >= 500 else "HTTP client error response observed" if status >= 400 else "Application informational event observed"
        elif parsed.get("auth_failure"):
            severity, event_type, summary = "warning", "authentication_failure", "Authentication failure observed"
        elif parsed.get("level") == "error":
            severity, event_type, summary = "error", "application_error", "Application error observed"
        elif parsed.get("level") == "warning":
            severity, event_type, summary = "warning", "application_warning", "Application warning observed"
        else:
            severity, event_type, summary = "info", "application_info", "Application informational event observed"
        events.append({"event_type": event_type, "severity": severity, "summary": summary})
        if len(events) >= limit:
            break
    return {"mode": "redacted_metadata", "redacted_events": events}


def summarize_lines(lines: list[str]) -> Counter:
    counts = Counter()
    for line in lines:
        record = parse_record(line)
        if record['kind'] == 'empty':
            continue
        counts['log_record_count'] += 1
        if record['kind'] == 'http_access':
            counts['http_request_count'] += 1
            counts['http_4xx_count'] += int(400 <= record['status'] < 500)
            counts['http_5xx_count'] += int(500 <= record['status'] < 600)
        elif record.get('level') == 'error':
            counts['log_error_count'] += 1
        elif record.get('level') == 'warning':
            counts['log_warning_count'] += 1
        counts['auth_failure_count'] += int(bool(record.get('auth_failure')))
        text = line.lower()
        counts['sensitive_record_count'] += int(bool(re.search(r'password|passwd|token|secret|api[_-]?key|authorization|cookie|@|\b(?:\d{1,3}\.){3}\d{1,3}\b', text)))
    return counts


def _make_event(source: str, category: str, counts: Counter, log_metadata: dict[str, Any] | None = None) -> TelemetryEvent:
    raw_metrics = dict(counts)
    if log_metadata is not None:
        raw_metrics["logs"] = log_metadata
    metrics = sanitize_metrics(raw_metrics)
    auth = counts.get('auth_failure_count', 0)
    err = counts.get('log_error_count', 0) + counts.get('http_5xx_count', 0)
    severity = 'high' if auth >= 10 or err >= 20 else 'medium' if auth >= 3 or err else 'low'
    return TelemetryEvent(payload_id=uuid4(), source_id=source, event_time=datetime.now(timezone.utc), source_timezone=_source_timezone(), metrics=metrics, health_state='Poor' if severity == 'high' else 'Fair' if severity == 'medium' else 'Good', event_category=category, severity=severity, alert_context='Locally parsed and redacted log records summarized; raw records and sensitive values remain local' if counts else None)


def collect_file_logs(state, patterns: str, archive=None, max_files: int = 100, max_bytes_per_file: int = 2_000_000) -> TelemetryEvent | None:
    if not patterns.strip():
        return None
    counts = Counter(); discovered = 0; inaccessible = 0; bytes_read = 0; redacted_events = []
    patterns_list = [part.strip() for part in patterns.split(';') if part.strip()]
    paths = sorted({name for pattern in patterns_list for name in glob.glob(pattern, recursive=True)})[:max_files]
    for name in paths:
        path = Path(name)
        try:
            if not path.is_file():
                continue
            discovered += 1
            stat = path.stat()
            state_key = 'filelog:' + str(path.resolve())
            saved = state.get(state_key, {})
            # Inode/device changes identify rename-and-create rotation; truncation resets offset.
            identity = f'{getattr(stat, "st_dev", 0)}:{getattr(stat, "st_ino", 0)}'
            offset = int(saved.get('offset', 0)) if isinstance(saved, dict) and saved.get('identity') == identity else 0
            if offset > stat.st_size:
                offset = 0
            with path.open('rb') as stream:
                stream.seek(offset)
                raw = stream.read(max_bytes_per_file)
                new_offset = stream.tell()
            if archive is not None and raw:
                archive.append(str(path), raw)
            decoded = raw.decode('utf-8', errors='replace')
            lines = decoded.splitlines()
            counts.update(summarize_lines(lines))
            redacted_events.extend(redacted_log_metadata(lines, max(0, 25-len(redacted_events)))["redacted_events"])
            bytes_read += len(raw)
            state.set(state_key, {'identity': identity, 'offset': new_offset, 'last_seen': time.time()})
        except (OSError, PermissionError):
            inaccessible += 1
    if not discovered and not inaccessible:
        return None
    counts.update({'log_source_files_discovered': discovered, 'log_source_files_inaccessible': inaccessible, 'log_bytes_processed': bytes_read})
    return _make_event('application_log_sources', 'application', counts, {'mode': 'redacted_metadata', 'redacted_events': redacted_events[:25]})


def _run_json(command: list[str], timeout: int = 15) -> dict | list | None:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def collect_docker_logs(state, enabled: bool = False, max_containers: int = 50, since_seconds: int = 120) -> TelemetryEvent | None:
    if not enabled:
        return None
    try:
        listing = subprocess.run(['docker', 'ps', '-q', '--no-trunc'], capture_output=True, text=True, timeout=10, check=False)
        containers = listing.stdout.splitlines() if listing.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        containers = None
    if containers is None:
        return _make_event('docker_container_logs', 'application', Counter({'container_runtime_unavailable_count': 1}))
    counts = Counter(); discovered = 0; failed = 0; redacted_events = []
    for container_id in containers[:max_containers]:
        discovered += 1
        key = 'docker_since:' + str(container_id)
        since = state.get(key)
        if not since:
            since = f'{max(1, since_seconds)}s'
        try:
            result = subprocess.run(['docker', 'logs', '--timestamps', '--since', str(since), str(container_id)], capture_output=True, text=True, timeout=20, check=False)
            if result.returncode != 0:
                failed += 1; continue
            lines = (result.stdout + '\n' + result.stderr).splitlines()
            counts.update(summarize_lines(lines))
            redacted_events.extend(redacted_log_metadata(lines, max(0, 25-len(redacted_events)))["redacted_events"])
            state.set(key, datetime.now(timezone.utc).isoformat())
        except (OSError, subprocess.TimeoutExpired):
            failed += 1
    counts.update({'container_count_discovered': discovered, 'container_log_collection_failure_count': failed})
    return _make_event('docker_container_logs', 'application', counts, {'mode': 'redacted_metadata', 'redacted_events': redacted_events[:25]})


def collect_kubernetes_logs(state, enabled: bool = False, max_pods: int = 100, since_seconds: int = 120) -> TelemetryEvent | None:
    if not enabled:
        return None
    pods = _run_json(['kubectl', 'get', 'pods', '-A', '-o', 'json'], timeout=20)
    if not isinstance(pods, dict):
        return _make_event('kubernetes_pod_logs', 'application', Counter({'kubernetes_api_unavailable_count': 1}))
    items = pods.get('items', [])
    counts = Counter(); discovered = 0; failed = 0; redacted_events = []
    for pod in items[:max_pods]:
        metadata = pod.get('metadata') or {}; spec = pod.get('spec') or {}
        namespace = str(metadata.get('namespace', 'default')); name = str(metadata.get('name', ''))
        if not name:
            continue
        for container in (spec.get('containers') or [])[:32]:
            cname = str(container.get('name', ''))
            if not cname:
                continue
            discovered += 1
            key = f'k8s_since:{namespace}:{name}:{cname}'
            since = state.get(key) or f'{max(1, since_seconds)}s'
            cmd = ['kubectl', 'logs', '-n', namespace, name, '-c', cname, '--since=' + str(since), '--timestamps=true']
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
                if result.returncode != 0:
                    failed += 1; continue
                lines = result.stdout.splitlines()
                counts.update(summarize_lines(lines))
                redacted_events.extend(redacted_log_metadata(lines, max(0, 25-len(redacted_events)))["redacted_events"])
                state.set(key, datetime.now(timezone.utc).isoformat())
            except (OSError, subprocess.TimeoutExpired):
                failed += 1
    counts.update({'container_count_discovered': discovered, 'container_log_collection_failure_count': failed})
    return _make_event('kubernetes_pod_logs', 'application', counts, {'mode': 'redacted_metadata', 'redacted_events': redacted_events[:25]})


def discover_default_log_patterns() -> str:
    """Return conservative common log paths; caller still runs under OS permissions."""
    import platform
    if platform.system() == "Windows":
        # Native Windows logs are collected through the Event Log adapter, not guessed file paths.
        return ""
    candidates = [
        "/var/log/syslog", "/var/log/messages", "/var/log/auth.log", "/var/log/secure",
        "/var/log/nginx/access.log", "/var/log/nginx/error.log",
        "/var/log/apache2/access.log", "/var/log/apache2/error.log",
        "/var/log/httpd/access_log", "/var/log/httpd/error_log",
    ]
    return ";".join(path for path in candidates if Path(path).exists())


def source_health_event(state, patterns: str) -> TelemetryEvent:
    patterns_list = [part.strip() for part in patterns.split(';') if part.strip()]
    paths = sorted({name for pattern in patterns_list for name in glob.glob(pattern, recursive=True)})[:100] if patterns_list else []
    now = time.time(); stale = 0; inaccessible = 0
    for path in paths:
        try:
            p = Path(path)
            if not p.is_file() or not os.access(p, os.R_OK):
                inaccessible += 1; continue
            age = now - p.stat().st_mtime
            stale += int(age > 86400)
        except OSError:
            inaccessible += 1
    return _make_event('log_source_health', 'infrastructure', Counter({'log_source_files_discovered': len(paths), 'log_source_files_inaccessible': inaccessible, 'log_source_files_stale': stale}))
