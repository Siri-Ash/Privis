"""Local source adapters. Raw records remain local; only aggregate metadata is emitted."""
from __future__ import annotations
import glob, json, os, re, socket, struct, subprocess, threading, time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from .models import TelemetryEvent
from .host_metrics import _source_timezone
from .privacy import sanitize_context, sanitize_metrics


def _event(source: str, category: str, metrics: dict, severity: str = 'low', context: str | None = None):
    return TelemetryEvent(payload_id=uuid4(), source_id=source, event_time=datetime.now(timezone.utc), source_timezone=_source_timezone(), metrics=sanitize_metrics(metrics), health_state='Good' if severity == 'low' else 'Fair', event_category=category, severity=severity, alert_context=sanitize_context(context))


class LocalState:
    def __init__(self, path):
        import sqlite3
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.dbmod = sqlite3
        with self.dbmod.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS adapter_state (state_key TEXT PRIMARY KEY, state_value TEXT NOT NULL)')
        try: os.chmod(self.path, 0o600)
        except OSError: pass
    def get(self, key, default=None):
        with self.dbmod.connect(self.path) as db:
            row = db.execute('SELECT state_value FROM adapter_state WHERE state_key=?', (key,)).fetchone()
        return json.loads(row[0]) if row else default
    def set(self, key, value):
        with self.dbmod.connect(self.path) as db:
            db.execute('INSERT INTO adapter_state VALUES (?,?) ON CONFLICT(state_key) DO UPDATE SET state_value=excluded.state_value', (key, json.dumps(value)))


def collect_application_logs(state: LocalState, patterns: str, max_files: int = 30, max_bytes: int = 1_000_000, encryption_key: str = "", key_id: str = "customer-master-key-01", archive=None):
    """Incrementally tail configured files; only counts/severity leave the host."""
    counts = Counter(); files = 0; errors = 0
    if not patterns.strip(): return None
    for name in glob.glob(patterns, recursive=False)[:max_files]:
        try:
            path = Path(name)
            if not path.is_file(): continue
            files += 1; key = 'appfile:' + str(path.resolve())
            st = path.stat(); offset = int(state.get(key, 0))
            if offset > st.st_size: offset = 0
            with path.open('rb') as f:
                f.seek(offset); data = f.read(max_bytes); new_offset = f.tell()
            # Optional encrypted archive is local-only; archive failures do not advance the cursor.
            if archive is not None and data:
                archive.append(str(path), data)
            # Decode only in memory unless local AES-GCM archive is explicitly enabled.
            for line in data.decode('utf-8', errors='ignore').splitlines():
                low = line.lower()
                if any(x in low for x in ('fatal', 'critical')): counts['application_error_count'] += 1
                elif 'error' in low or 'exception' in low: counts['application_error_count'] += 1
                elif 'warn' in low: counts['application_warning_count'] += 1
                if re.search(r'(?i)(password|passwd|token|secret|api[_-]?key)\s*[:=]', line): errors += 1
            state.set(key, new_offset)
        except (OSError, PermissionError):
            errors += 1
    if files == 0 and errors == 0: return None
    metrics = {'application_log_files_monitored': files, 'application_warning_count': counts['application_warning_count'], 'application_error_count': counts['application_error_count'], 'application_sensitive_line_count_redacted': errors}
    sev = 'high' if counts['application_error_count'] >= 10 else 'medium' if counts['application_error_count'] else 'low'
    event = _event('application_logs', 'application', metrics, sev, 'Application log metadata summarized locally; raw log content was not transmitted in cleartext')
    # Raw log lines are never attached to telemetry, even encrypted. They remain local.
    return event


class DatagramAggregator:
    """Bounded local UDP syslog/NetFlow receiver with metadata-only counters."""
    def __init__(self, host: str, port: int, kind: str):
        self.host, self.port, self.kind = host, port, kind
        self.counts = Counter(); self.lock = threading.Lock(); self.stop_event = threading.Event(); self.thread = None; self.sock = None
    def start(self):
        if self.thread and self.thread.is_alive(): return
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(1.0); self.sock.bind((self.host, self.port))
        self.thread = threading.Thread(target=self._serve, daemon=True, name=f'{self.kind}-udp'); self.thread.start()
    def _serve(self):
        while not self.stop_event.is_set():
            try: data, _addr = self.sock.recvfrom(65535)
            except socket.timeout: continue
            except OSError: break
            with self.lock:
                if self.kind == 'syslog':
                    text = data[:8192].decode('utf-8', errors='ignore').lower()
                    self.counts['syslog_message_count'] += 1
                    if re.search(r'\b(err|error|crit|critical|alert|emerg)\b', text): self.counts['syslog_error_count'] += 1
                    elif re.search(r'\b(warn|warning)\b', text): self.counts['syslog_warning_count'] += 1
                    if any(k in text for k in ('failed password', 'authentication failure', 'invalid user')): self.counts['syslog_auth_failure_count'] += 1
                elif self.kind == 'netflow':
                    # NetFlow v5 header is 24 bytes; record length is 48 bytes.
                    if len(data) >= 24:
                        version, n = struct.unpack('!HH', data[:4])
                        if version == 5:
                            valid = min(n, max(0, (len(data)-24)//48))
                            self.counts['flow_record_count'] += valid
                            self.counts['flow_packet_count'] += sum(struct.unpack('!I', data[24+i*48+16:24+i*48+20])[0] for i in range(valid))
                            self.counts['flow_octet_count'] += sum(struct.unpack('!I', data[24+i*48+20:24+i*48+24])[0] for i in range(valid))
                            self.counts['flow_export_packet_count'] += 1
    def snapshot(self):
        with self.lock: values = dict(self.counts); self.counts.clear()
        return values
    def close(self):
        self.stop_event.set()
        if self.sock:
            try: self.sock.close()
            except OSError: pass
        if self.thread: self.thread.join(timeout=2)


def collect_snmp_summary(targets: str, community: str, timeout: int = 2):
    """Poll standard interface counters with Net-SNMP snmpwalk executable when installed."""
    if not targets.strip(): return None
    # Standard IF-MIB counters: ifInOctets, ifOutOctets, ifOperStatus.
    totals = Counter(); devices = 0; failures = 0
    for target in [x.strip() for x in targets.split(',') if x.strip()][:32]:
        devices += 1
        try:
            p = subprocess.run(['snmpwalk', '-On', '-v2c', '-c', community, '-t', str(timeout), '-r', '0', target, '1.3.6.1.2.1.2.2.1'], capture_output=True, text=True, timeout=timeout+2, check=False)
            if p.returncode != 0: failures += 1; continue
            for line in p.stdout.splitlines():
                m = re.search(r'\.1\.3\.6\.1\.2\.1\.2\.2\.1\.2\.(\d+)\s*=\s*Counter32:\s*(\d+)', line)
                if m: totals['snmp_interface_in_octets'] += int(m.group(2))
                m = re.search(r'\.1\.3\.6\.1\.2\.1\.2\.2\.1\.16\.(\d+)\s*=\s*Counter32:\s*(\d+)', line)
                if m: totals['snmp_interface_out_octets'] += int(m.group(2))
                m = re.search(r'\.1\.3\.6\.1\.2\.1\.2\.2\.1\.14\.(\d+)\s*=\s*Counter32:\s*(\d+)', line)
                if m: totals['snmp_interface_error_count'] += int(m.group(2))
                m = re.search(r'\.1\.3\.6\.1\.2\.1\.2\.2\.1\.13\.(\d+)\s*=\s*Counter32:\s*(\d+)', line)
                if m: totals['snmp_interface_discard_count'] += int(m.group(2))
                m = re.search(r'\.1\.3\.6\.1\.2\.1\.2\.2\.1\.8\.(\d+)\s*=\s*INTEGER:\s*(\d+)', line)
                if m:
                    totals['snmp_interface_count'] += 1
                    if int(m.group(2)) == 1: totals['snmp_interface_up_count'] += 1
        except (OSError, subprocess.TimeoutExpired): failures += 1
    metrics = {'snmp_device_count': devices, 'snmp_device_poll_failure_count': failures, **totals}
    sev = 'medium' if failures else 'low'
    return _event('snmp_network_devices', 'network', metrics, sev, 'SNMP interface counters aggregated locally')


def collect_tcp_connectivity(targets: str, timeout: float = 2.0):
    """Measure TCP connection latency/availability without ICMP or exporting target identities."""
    import statistics
    results = []
    parsed_targets = [item.strip() for item in targets.split(",") if item.strip()][:64]
    for item in parsed_targets:
        try:
            host, port_text = item.rsplit(":", 1)
            port = int(port_text)
            if not host or not (1 <= port <= 65535):
                raise ValueError("invalid TCP probe target")
            started = time.perf_counter()
            with socket.create_connection((host.strip("[]"), port), timeout=timeout):
                results.append((time.perf_counter() - started) * 1000.0)
        except (OSError, ValueError, TimeoutError):
            results.append(None)
    if not results:
        return None
    successes = [value for value in results if value is not None]
    failures = len(results) - len(successes)
    metrics = {
        "tcp_probe_target_count": len(results),
        "tcp_probe_success_count": len(successes),
        "tcp_probe_failure_count": failures,
        "tcp_connect_failure_percent": round(failures / len(results) * 100, 2),
    }
    if successes:
        metrics["tcp_connect_latency_ms_avg"] = round(statistics.fmean(successes), 3)
        metrics["tcp_connect_latency_ms_max"] = round(max(successes), 3)
    severity = "high" if failures == len(results) else "medium" if failures else "low"
    return _event("tcp_connectivity_summary", "network", metrics, severity,
                  "TCP connection latency and availability summarized locally; target addresses are not exported")
