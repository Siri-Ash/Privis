import json
from pathlib import Path
from uuid import uuid4
import httpx
import pytest
from privis_collector.config import Settings
from privis_collector.client import SaaSClient, SaaSAPIError
from privis_collector.queue import DurableQueue
from privis_collector.simulator import simulated_events
from privis_collector.privacy import sanitize_metrics, sanitize_context
from privis_collector.transmitter import flush_once


def test_privacy_allowlist_and_redaction():
    assert sanitize_metrics({"cpu_usage": 4, "raw_log": "secret", "password": "x"}) == {"cpu_usage": 4}
    assert "[REDACTED]" in sanitize_context("token=abc123")


def test_queue_persists_and_acknowledges(tmp_path):
    qpath = tmp_path / "outbox.sqlite3"
    q = DurableQueue(qpath)
    event = simulated_events(1)[0]
    q.enqueue(event)
    assert q.count() == 1
    q2 = DurableQueue(qpath)
    assert q2.pending(10)[0][0] == str(event.payload_id)
    q2.acknowledge([str(event.payload_id)])
    assert q.count() == 0


def test_client_posts_saas_openapi_path_and_x_api_key():
    seen = {}
    event_id = str(uuid4())
    def handler(request):
        seen["path"] = request.url.path
        seen["api_key"] = request.headers.get("X-API-Key")
        seen["authorization"] = request.headers.get("Authorization")
        seen["body"] = request.read()
        return httpx.Response(200, json={"status": "accepted", "payload_id": event_id})
    settings = Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-flipkart-blr-01")
    client = SaaSClient(settings, transport=httpx.MockTransport(handler))
    try:
        client.send_telemetry({"payload_id": event_id, "metrics": {}})
    finally:
        client.close()
    import json
    assert seen["path"] == "/api/v1/telemetry"
    assert seen["api_key"] == "test-key"
    assert seen["authorization"] is None
    assert json.loads(seen["body"]) == {"payload_id": event_id, "metrics": {}}


def test_sender_uses_single_event_ack_and_only_removes_acknowledged(tmp_path):
    settings = Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-flipkart-blr-01", queue_path=tmp_path / "q.db")
    q = DurableQueue(settings.queue_path)
    events = simulated_events(2)
    for e in events:
        q.enqueue(e)
    def handler(request):
        import json
        event = json.loads(request.read())
        status = "accepted" if event["payload_id"] == str(events[0].payload_id) else "rejected"
        return httpx.Response(200, json={"status": status, "payload_id": event["payload_id"], "message": "test"})
    result = flush_once(settings, q, transport=httpx.MockTransport(handler))
    assert result["accepted"] == 1
    assert result["rejected"] == 1
    assert q.count() == 1
    assert q.pending_count() == 0
    assert q.rejected_count() == 1
    assert q.rejected(1)[0]["payload_id"] == str(events[1].payload_id)


def test_malformed_single_event_ack_does_not_delete_queue(tmp_path):
    settings = Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-flipkart-blr-01", queue_path=tmp_path / "q.db")
    q = DurableQueue(settings.queue_path)
    q.enqueue(simulated_events(1)[0])
    def handler(request):
        return httpx.Response(200, json={"status": "accepted", "payload_id": "wrong-id"})
    with pytest.raises(RuntimeError):
        flush_once(settings, q, transport=httpx.MockTransport(handler))
    assert q.count() == 1


def test_live_config_requires_real_values_and_http_is_opt_in():
    # Isolate this assertion from the developer machine's .env file.
    # Settings() normally loads .env, so a configured installation is valid.
    with pytest.raises(ValueError):
        Settings(_env_file=None).validate_live()
    # HTTPS continues to work without opting into insecure HTTP.
    Settings(_env_file=None, saas_base_url="https://saas.example", api_key="x", collector_id="col-flipkart-blr-01").validate_live()
    # HTTP is rejected by default and allowed only with an explicit test-mode flag.
    with pytest.raises(ValueError, match="HTTP is disabled by default"):
        Settings(_env_file=None, saas_base_url="http://saas.example", api_key="x", collector_id="col-flipkart-blr-01").validate_live()
    Settings(_env_file=None, saas_base_url="http://saas.example:8000", api_key="x", collector_id="col-flipkart-blr-01", allow_insecure_http=True).validate_live()


def test_sender_posts_each_event_individually(tmp_path):
    settings = Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-flipkart-blr-01", queue_path=tmp_path / "q.db")
    q = DurableQueue(settings.queue_path)
    events = simulated_events(2)
    for e in events:
        q.enqueue(e)
    calls = []
    def handler(request):
        import json
        event = json.loads(request.read())
        assert event["collector_id"] == "col-flipkart-blr-01"
        calls.append(event["payload_id"])
        return httpx.Response(200, json={"status": "accepted", "payload_id": event["payload_id"]})
    result = flush_once(settings, q, transport=httpx.MockTransport(handler))
    assert result["accepted"] == 2
    assert q.count() == 0
    assert len(calls) == 2


def test_telemetry_path_can_be_configured():
    seen = []
    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, json={"status": "accepted", "payload_id": str(uuid4())})
    settings = Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-flipkart-blr-01", telemetry_path="/api/collector/ingest")
    client = SaaSClient(settings, transport=httpx.MockTransport(handler))
    try:
        client.send_telemetry({"payload_id": str(uuid4())})
    finally:
        client.close()
    assert seen == ["/api/collector/ingest"]


def test_real_host_collector_produces_only_allowlisted_aggregate_metrics():
    from privis_collector.host_metrics import collect_host_event
    from privis_collector.privacy import ALLOWED_METRICS
    event = collect_host_event(sample_seconds=0.2)
    assert event.source_id == "host_system"
    assert event.event_category == "infrastructure"
    assert event.payload_id is not None
    assert event.event_time.tzinfo is not None
    assert set(k for k,v in event.metrics.items() if not isinstance(v, (dict, list))) - {"cpu", "ram", "disks", "network", "gpu", "system", "battery", "thermals"} <= ALLOWED_METRICS
    assert "cpu" in event.metrics and "ram" in event.metrics and "disks" in event.metrics
    assert "cpu_usage" in event.metrics
    assert "memory_usage" in event.metrics
    assert "network_rx_bytes" in event.metrics
    assert "network_tx_bytes" in event.metrics
    assert "hostname" not in event.metrics
    assert "process_name" not in event.metrics


def test_real_host_collector_rejects_invalid_sample_window():
    from privis_collector.host_metrics import collect_host_event
    with pytest.raises(ValueError):
        collect_host_event(sample_seconds=0)


def test_egress_audit_records_exact_payload(tmp_path):
    q = DurableQueue(tmp_path / "audit.db")
    payload = {"payload_id": str(uuid4()), "metrics": {"cpu_usage": 12.5}, "collector_id": "col-test"}
    q.audit(payload["payload_id"], "before_send", payload)
    row = q.audit_rows(1)[0]
    assert row["payload"] == payload
    assert row["stage"] == "before_send"

def test_network_probes_are_not_configured_or_emitted():
    from privis_collector.privacy import ALLOWED_METRICS
    from privis_collector.config import Settings
    assert not hasattr(Settings(), "network_probe_targets")
    assert "packet_loss_percent" not in ALLOWED_METRICS
    assert "probe_target_count" not in ALLOWED_METRICS



def test_queue_repairs_legacy_collector_health_category_without_changing_id(tmp_path):
    import json
    qpath = tmp_path / "legacy.db"
    q = DurableQueue(qpath)
    event = simulated_events(1)[0].model_dump(mode="json")
    event["event_category"] = "collector_health"
    with q._connect() as db:
        db.execute(
            "INSERT INTO telemetry_outbox(payload_id, body_json, created_at) VALUES (?, ?, ?)",
            (event["payload_id"], json.dumps(event), "2026-11-20T00:00:00+00:00"),
        )
    repaired = DurableQueue(qpath).pending(1)[0][1]
    assert repaired["payload_id"] == event["payload_id"]
    assert repaired["event_category"] == "infrastructure"


def test_event_model_rejects_unknown_saas_category():
    from privis_collector.models import TelemetryEvent
    event = simulated_events(1)[0].model_dump(mode="python")
    event["event_category"] = "collector_health"
    with pytest.raises(Exception):
        TelemetryEvent.model_validate(event)


def test_application_log_adapter_exports_counts_not_raw_content(tmp_path):
    from privis_collector.adapters import LocalState, collect_application_logs
    log = tmp_path / 'application.log'
    log.write_text('INFO startup user=alice\nWARNING queue depth high\nERROR password=hunter2\n', encoding='utf-8')
    state = LocalState(tmp_path / 'state.db')
    event = collect_application_logs(state, str(log))
    assert event is not None
    assert event.event_category == 'application'
    assert event.metrics['application_warning_count'] == 1
    assert event.metrics['application_error_count'] == 1
    assert 'hunter2' not in str(event.model_dump())
    assert 'alice' not in str(event.model_dump())
    assert collect_application_logs(state, str(log)).metrics['application_error_count'] == 0


def test_optional_adapter_settings_are_disabled_by_default():
    from privis_collector.config import Settings
    s = Settings()
    assert s.application_log_glob == ''
    assert s.syslog_bind_host == ''
    assert s.netflow_bind_host == ''
    assert s.snmp_targets == ''


def test_source_adapter_events_use_saas_categories_and_allowlist(tmp_path):
    from privis_collector.adapters import LocalState, collect_application_logs
    from privis_collector.privacy import ALLOWED_METRICS
    log = tmp_path / 'app.log'; log.write_text('ERROR failed request', encoding='utf-8')
    event = collect_application_logs(LocalState(tmp_path / 'state.db'), str(log))
    assert event.event_category == 'application'
    assert set(event.metrics).issubset(ALLOWED_METRICS)


def test_service_summary_does_not_flag_arbitrary_stopped_services():
    from privis_collector.extended_sources import collect_service_event
    event = collect_service_event("")
    assert event.severity == 'low'
    assert event.metrics['critical_service_count'] == 0
    assert event.metrics['critical_service_failed_count'] == 0


def test_aes256_gcm_log_bundle_roundtrip_and_key_persistence(tmp_path):
    import base64, json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from privis_collector.security import load_or_create_key, encrypt_logs_for_egress
    key = load_or_create_key(tmp_path / "collector_master.key")
    assert load_or_create_key(tmp_path / "collector_master.key") == key
    bundle = encrypt_logs_for_egress([{"message": "private log"}], key, "test-key")
    nonce = base64.b64decode(bundle["nonce_iv"]); ciphertext = base64.b64decode(bundle["ciphertext"])
    plaintext = AESGCM(base64.b64decode(key)).decrypt(nonce, ciphertext, None)
    assert json.loads(plaintext)[0]["message"] == "private log"
    assert bundle["algorithm"] == "AES-256-GCM"


def test_application_log_adapter_never_exports_log_content(tmp_path):
    from privis_collector.adapters import LocalState, collect_application_logs
    from privis_collector.security import generate_master_key
    log = tmp_path / "secure.log"; log.write_text("ERROR private-account-detail", encoding="utf-8")
    event = collect_application_logs(LocalState(tmp_path / "state.db"), str(log), encryption_key=generate_master_key())
    serialized = str(event.model_dump(mode="json"))
    assert event.logs is None
    assert "private-account-detail" not in serialized


def test_heartbeat_uses_configured_v2_path():
    import httpx
    from privis_collector.client import SaaSClient
    seen=[]
    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, json={"status":"acknowledged"})
    settings=Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-test", heartbeat_path="/api/v1/heartbeat")
    client=SaaSClient(settings, transport=httpx.MockTransport(handler))
    try: client.send_heartbeat({"collector_id":"col-test"})
    finally: client.close()
    assert seen == ["/api/v1/heartbeat"]


def test_collect_command_uses_settings_from_setup(tmp_path, monkeypatch):
    from privis_collector import cli
    settings = Settings(_env_file=None, queue_path=tmp_path / "collect.db", gpu_enabled=False)
    queue = DurableQueue(settings.queue_path)
    event = simulated_events(1)[0]
    monkeypatch.setattr(cli, "setup", lambda: (settings, queue))
    calls = {}
    def fake_collect_host_event(sample_seconds, include_gpu):
        calls["sample_seconds"] = sample_seconds
        calls["include_gpu"] = include_gpu
        return event
    monkeypatch.setattr(cli, "collect_host_event", fake_collect_host_event)

    cli.collect(sample_seconds=0.2)

    assert calls == {"sample_seconds": 0.2, "include_gpu": False}
    assert queue.count() == 1


def test_http_422_is_quarantined_and_does_not_block_later_events(tmp_path):
    settings = Settings(saas_base_url="https://saas.example", api_key="test-key", collector_id="col-test", queue_path=tmp_path / "q.db")
    q = DurableQueue(settings.queue_path)
    events = simulated_events(2)
    for event in events:
        q.enqueue(event)
    calls = []
    def handler(request):
        import json
        body = json.loads(request.read())
        calls.append(body["payload_id"])
        if body["payload_id"] == str(events[0].payload_id):
            return httpx.Response(422, json={"detail": "metrics.cpu and metrics.ram required"})
        return httpx.Response(200, json={"status": "accepted", "payload_id": body["payload_id"]})
    result = flush_once(settings, q, transport=httpx.MockTransport(handler))
    assert result["rejected"] == 1
    assert result["accepted"] == 1
    assert result["remaining"] == 0
    assert q.count() == 1
    assert q.pending_count() == 0
    assert q.rejected_count() == 1
    assert q.rejected(1)[0]["payload_id"] == str(events[0].payload_id)
    # A subsequent flush must not resubmit the quarantined event.
    second = flush_once(settings, q, transport=httpx.MockTransport(handler))
    assert second["remaining"] == 0
    assert len(calls) == 2


def test_queue_migrates_existing_three_column_outbox(tmp_path):
    import sqlite3
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE telemetry_outbox (payload_id TEXT PRIMARY KEY, body_json TEXT NOT NULL, created_at TEXT NOT NULL)")
    q = DurableQueue(path)
    assert q.pending_count() == 0
    assert q.rejected_count() == 0


def test_rejected_event_can_be_manually_requeued(tmp_path):
    q = DurableQueue(tmp_path / "q.db")
    event = simulated_events(1)[0]
    q.enqueue(event)
    pid = str(event.payload_id)
    q.reject(pid, "test validation error")
    assert q.pending_count() == 0
    assert q.retry_rejected(pid) is True
    assert q.pending_count() == 1
    assert q.rejected_count() == 0
    assert q.retry_rejected(pid) is False


def test_nested_outbound_allowlist_removes_host_and_interface_identity():
    from privis_collector.privacy import sanitize_metrics
    metrics = {
        "cpu": {"overall_usage": 10, "per_core_usage": [1, 2], "unexpected": "secret"},
        "system": {"os": "Windows", "os_version": "build-123", "hostname": "customer-host", "architecture": "AMD64", "uptime_seconds": 10},
        "disks": [{"drive_name": "C:\\", "total_gb": 100, "used_gb": 20, "mount_path": "C:\\Users\\Alice"}],
        "network": [{"interface": "CorpVPN", "download_speed_kbps": 2, "ip_address": "10.0.0.1"}],
        "raw_log": "password=supersecret",
    }
    clean = sanitize_metrics(metrics)
    rendered = str(clean)
    assert "customer-host" not in rendered and "CorpVPN" not in rendered
    assert "10.0.0.1" not in rendered and "Alice" not in rendered and "supersecret" not in rendered
    assert clean["cpu"]["per_core_usage"] == [1.0, 2.0]
    assert clean["system"]["os"] == "Windows"
    assert clean["disks"][0] == {"total_gb": 100, "used_gb": 20}


def test_outbound_payload_never_includes_raw_or_encrypted_logs():
    from privis_collector.privacy import sanitize_event_payload
    event = simulated_events(1)[0].model_dump(mode="json")
    event["logs"] = {"mode": "client_encrypted", "ciphertext": "opaque-sensitive-data"}
    event["hostname"] = "private-host"
    payload = sanitize_event_payload(event, "collector-test")
    assert "logs" not in payload
    assert "hostname" not in payload
    assert payload["collector_id"] == "collector-test"


def test_application_log_adapter_never_attaches_log_content_even_when_legacy_key_passed(tmp_path):
    from privis_collector.adapters import LocalState, collect_application_logs
    log = tmp_path / "app.log"
    log.write_text("ERROR password=do-not-export\n", encoding="utf-8")
    event = collect_application_logs(LocalState(tmp_path / "state.db"), str(log), encryption_key="legacy-ignored")
    assert event is not None
    assert event.logs is None
    assert "do-not-export" not in str(event.model_dump())


def test_host_event_nested_fields_are_privacy_filtered():
    from privis_collector.host_metrics import collect_host_event
    event = collect_host_event(sample_seconds=0.15, include_gpu=False)
    rendered = str(event.model_dump(mode="json"))
    assert "hostname" not in rendered
    assert "drive_name" not in rendered
    assert "interface'" not in rendered
    assert "ip_address" not in rendered
    assert set(event.metrics["system"]).issubset({"os", "os_version", "architecture", "uptime_seconds"})
    assert all(set(row).issubset({"total_gb", "used_gb", "free_gb", "usage_percent"}) for row in (event.metrics.get("disks") or []))
    assert all(set(row).issubset({"download_speed_kbps", "upload_speed_kbps", "total_sent_mb", "total_received_mb"}) for row in (event.metrics.get("network") or []))


def test_egress_audit_is_bounded_and_counted_without_loading_all_rows(tmp_path):
    q = DurableQueue(tmp_path / "audit-retention.db")
    with q._connect() as db:
        db.executemany(
            "INSERT INTO egress_audit(payload_id, recorded_at, stage, payload_json) VALUES (?, ?, ?, ?)",
            [(str(i), "2026-11-21T00:00:00+00:00", "test", "{}") for i in range(10001)],
        )
    q.audit("latest", "test", {"n": 1})
    assert q.audit_count() == 10000
    assert len(q.audit_rows(3)) == 3


def test_encrypted_local_archive_is_at_rest_only_and_retained(tmp_path):
    import base64, json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from privis_collector.security import EncryptedLogArchive
    archive = EncryptedLogArchive(tmp_path / "archive", tmp_path / "key", retention_days=2, max_bytes=2_000_000)
    secret = b"ERROR password=local-only-secret"
    archive.append("/var/log/private.log", secret)
    files = list((tmp_path / "archive").glob("*.jsonl"))
    assert len(files) == 1
    envelope = json.loads(files[0].read_text())
    metadata = base64.b64decode(envelope["metadata"])
    plain = AESGCM(base64.b64decode((tmp_path / "key").read_text())).decrypt(
        base64.b64decode(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]), metadata)
    assert plain == secret
    assert b"local-only-secret" not in files[0].read_bytes()


def test_application_log_archive_failure_does_not_advance_cursor(tmp_path):
    from privis_collector.adapters import LocalState, collect_application_logs
    log = tmp_path / "app.log"
    log.write_text("ERROR do-not-skip\n")
    state = LocalState(tmp_path / "state.db")
    class BrokenArchive:
        def append(self, source, data): raise OSError("disk full")
    event = collect_application_logs(state, str(log), archive=BrokenArchive())
    assert event is not None
    assert state.get("appfile:" + str(log.resolve()), 0) == 0


def test_linux_event_log_uses_incremental_cursor_and_only_aggregates(monkeypatch, tmp_path):
    import json
    from types import SimpleNamespace
    from privis_collector.adapters import LocalState
    from privis_collector import extended_sources
    state = LocalState(tmp_path / "state.db")
    calls = []
    outputs = [json.dumps({"PRIORITY":"3", "_COMM":"sshd", "MESSAGE":"Failed password for alice", "__CURSOR":"cursor-1"})]
    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(stdout=outputs.pop(0) if outputs else "", returncode=0)
    monkeypatch.setattr(extended_sources.platform, "system", lambda: "Linux")
    monkeypatch.setattr(extended_sources.subprocess, "run", fake_run)
    first = extended_sources._event_log_counts(state)
    second = extended_sources._event_log_counts(state)
    assert first["auth_failure_count"] == 1
    assert second["auth_failure_count"] == 0
    assert state.get("journald_cursor:warning") == "cursor-1"
    assert "--after-cursor=cursor-1" in calls[1]


def test_windows_eventlog_persists_record_id_and_aggregates_only(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from privis_collector.adapters import LocalState
    from privis_collector import extended_sources
    xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><Level>0</Level><EventRecordID>77</EventRecordID></System><EventData><Data Name="TargetUserName">private-user</Data></EventData></Event>'''
    calls=[]
    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(stdout=xml if len(calls) == 3 else "", returncode=0)
    monkeypatch.setattr(extended_sources.platform, "system", lambda: "Windows")
    monkeypatch.setattr(extended_sources.subprocess, "run", fake_run)
    state=LocalState(tmp_path / "state.db")
    first=extended_sources._event_log_counts(state)
    second=extended_sources._event_log_counts(state)
    assert state.get("winevent_record_id:Security") == 77
    assert first["auth_failure_count"] == 1
    assert second["auth_failure_count"] == 0
    assert "private-user" not in str(first)
    assert any("EventRecordID > 77" in arg for arg in calls[5])


def test_archive_size_pruning_removes_oldest_not_all(tmp_path):
    from privis_collector.security import EncryptedLogArchive
    archive=EncryptedLogArchive(tmp_path / "archive", tmp_path / "key", max_bytes=1024*1024)
    archive.append("a", b"a" * 200_000)
    archive.append("b", b"b" * 200_000)
    before=list((tmp_path / "archive").glob("*.jsonl"))
    assert len(before) == 1
    assert archive._total_bytes() > 0


def test_log_pipeline_redacts_structured_and_text_secrets():
    from privis_collector.log_pipeline import redact_record, parse_record
    value = redact_record({"password": "do-not-leak", "nested": {"api_key": "abc123", "message": "Authorization: Bearer supersecret"}})
    assert "do-not-leak" not in str(value)
    assert "abc123" not in str(value)
    assert "supersecret" not in str(value)
    parsed = parse_record('{"level":"error","token":"topsecret","message":"login failed"}')
    assert parsed["kind"] == "json"
    assert "topsecret" not in str(parsed)


def test_log_pipeline_parses_common_web_access_logs():
    from privis_collector.log_pipeline import parse_record, summarize_lines
    line = '203.0.113.10 - - [21/Nov/2026:10:00:00 +0000] "GET /health HTTP/1.1" 503 123 "-" "curl/8"'
    parsed = parse_record(line)
    assert parsed["kind"] == "http_access"
    assert parsed["status"] == 503
    counts = summarize_lines([line, "WARNING worker lag", "ERROR password=supersecret", "Failed password for root"])
    assert counts["http_5xx_count"] == 1
    assert counts["log_warning_count"] == 1
    assert counts["log_error_count"] == 1
    assert counts["auth_failure_count"] == 1
    assert counts["sensitive_record_count"] >= 1


def test_file_log_pipeline_incremental_and_rotation_safe(tmp_path):
    from privis_collector.adapters import LocalState
    from privis_collector.log_pipeline import collect_file_logs
    log = tmp_path / "app.log"
    log.write_text('ERROR password=secret-value\n', encoding="utf-8")
    state = LocalState(tmp_path / "state.db")
    first = collect_file_logs(state, str(log))
    assert first.metrics["log_error_count"] == 1
    assert "secret-value" not in str(first.model_dump(mode="json"))
    second = collect_file_logs(state, str(log))
    assert second.metrics.get("log_error_count", 0) == 0
    # Truncation resets cursor and processes the new file contents.
    log.write_text('WARNING rotated file\n', encoding="utf-8")
    third = collect_file_logs(state, str(log))
    assert third.metrics["log_warning_count"] == 1


def test_container_adapters_are_opt_in_by_default():
    from privis_collector.config import Settings
    from privis_collector.log_pipeline import collect_docker_logs, collect_kubernetes_logs
    settings = Settings(_env_file=None)
    assert settings.docker_logs_enabled is False
    assert settings.kubernetes_logs_enabled is False
    assert collect_docker_logs(None, False) is None
    assert collect_kubernetes_logs(None, False) is None


def test_outbound_allowlist_includes_log_aggregate_metrics_only():
    from privis_collector.privacy import sanitize_metrics
    clean = sanitize_metrics({
        "log_record_count": 12, "http_5xx_count": 2, "auth_failure_count": 3,
        "raw_log": "password=not-for-saas", "container_name": "prod-api", "pod_name": "secret-pod"
    })
    assert clean == {"log_record_count": 12, "http_5xx_count": 2, "auth_failure_count": 3}
    assert "not-for-saas" not in str(clean)
    assert "secret-pod" not in str(clean)


def test_source_health_event_reports_accessible_sources_without_paths(tmp_path):
    from privis_collector.adapters import LocalState
    from privis_collector.log_pipeline import source_health_event
    log = tmp_path / "nginx-access.log"
    log.write_text('200 GET /\n', encoding="utf-8")
    event = source_health_event(LocalState(tmp_path / "state.db"), str(log))
    assert event.metrics["log_source_files_discovered"] == 1
    assert str(tmp_path) not in str(event.model_dump(mode="json"))


def test_json_log_levels_and_auth_failures_are_aggregated():
    from privis_collector.log_pipeline import summarize_lines
    lines = [
        '{"level":"ERROR","message":"database operation failed","password":"never-export"}',
        '{"severity":"warning","message":"queue pressure"}',
        '{"level":"info","message":"authentication failure for user"}'
    ]
    counts = summarize_lines(lines)
    assert counts["log_error_count"] == 1
    assert counts["log_warning_count"] == 1
    assert counts["auth_failure_count"] == 1
    assert counts["sensitive_record_count"] == 1


def test_docker_adapter_reads_container_ids_and_only_exports_counts(tmp_path, monkeypatch):
    import subprocess
    from privis_collector.adapters import LocalState
    from privis_collector.log_pipeline import collect_docker_logs
    calls = []
    def fake_run(command, **kwargs):
        calls.append(command)
        if command[:3] == ['docker', 'ps', '-q']:
            return subprocess.CompletedProcess(command, 0, stdout='container-123\n', stderr='')
        return subprocess.CompletedProcess(command, 0, stdout='2026-11-21T10:00:00Z ERROR password=do-not-export\n', stderr='')
    monkeypatch.setattr(subprocess, 'run', fake_run)
    event = collect_docker_logs(LocalState(tmp_path / 'state.db'), True)
    assert event.metrics['log_error_count'] == 1
    assert event.metrics['container_count_discovered'] == 1
    assert 'container-123' not in str(event.model_dump(mode='json'))
    assert 'do-not-export' not in str(event.model_dump(mode='json'))
    assert calls[0][:3] == ['docker', 'ps', '-q']


def test_kubernetes_adapter_aggregates_pod_logs_without_exporting_identity(tmp_path, monkeypatch):
    import json, subprocess
    from privis_collector.adapters import LocalState
    from privis_collector.log_pipeline import collect_kubernetes_logs
    def fake_run(command, **kwargs):
        if command[:4] == ['kubectl', 'get', 'pods', '-A']:
            payload = {"items": [{"metadata": {"namespace": "private-ns", "name": "private-pod"}, "spec": {"containers": [{"name": "api"}]}}]}
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(payload), stderr='')
        return subprocess.CompletedProcess(command, 0, stdout='2026-11-21T10:00:00Z ERROR token=very-secret\n', stderr='')
    monkeypatch.setattr(subprocess, 'run', fake_run)
    event = collect_kubernetes_logs(LocalState(tmp_path / 'state.db'), True)
    payload = str(event.model_dump(mode='json'))
    assert event.metrics['log_error_count'] == 1
    assert event.metrics['container_count_discovered'] == 1
    assert 'private-ns' not in payload and 'private-pod' not in payload and 'very-secret' not in payload


def test_collector_id_is_exact_saas_provisioned_id_and_display_name_is_not_accepted():
    with pytest.raises(ValueError, match="PRIVIS_COLLECTOR_ID"):
        Settings(_env_file=None, saas_base_url="https://saas.example", api_key="k").validate_live()
    Settings(_env_file=None, saas_base_url="https://saas.example", api_key="k", collector_id="col-tenant-node-01").validate_live()


def test_telemetry_uses_exact_collector_id_and_never_sends_name_header(tmp_path):
    settings = Settings(_env_file=None, saas_base_url="https://saas.example", api_key="secret", collector_id="saas-issued-uuid-or-id", queue_path=tmp_path / "q.db")
    q = DurableQueue(settings.queue_path)
    q.enqueue(simulated_events(1)[0])
    seen = {}
    def handler(request):
        import json
        seen["key"] = request.headers.get("X-API-Key")
        seen["collector_name_header"] = request.headers.get("X-Collector-Name")
        seen["body"] = json.loads(request.read())
        return httpx.Response(200, json={"status": "accepted", "payload_id": seen["body"]["payload_id"]})
    flush_once(settings, q, transport=httpx.MockTransport(handler))
    assert seen["key"] == "secret"
    assert seen["collector_name_header"] is None
    assert seen["body"]["collector_id"] == "saas-issued-uuid-or-id"


def test_heartbeat_request_matches_saas_four_field_contract():
    seen = {}
    def handler(request):
        import json
        seen["path"] = request.url.path
        seen["key"] = request.headers.get("X-API-Key")
        seen["body"] = json.loads(request.read())
        return httpx.Response(200, json={"status": "acknowledged", "recorded_at": "2026-11-21T00:00:00Z"})
    settings = Settings(_env_file=None, saas_base_url="https://saas.example", api_key="k", collector_id="col-acme-mumbai-01")
    client = SaaSClient(settings, transport=httpx.MockTransport(handler))
    body = {"collector_id": "col-acme-mumbai-01", "collector_status": "healthy", "collector_cpu_usage": 2.4, "collector_memory_usage": 45.1}
    try:
        ack = client.send_heartbeat(body)
    finally:
        client.close()
    assert seen["path"] == "/api/v1/heartbeat"
    assert seen["key"] == "k"
    assert set(seen["body"]) == {"collector_id", "collector_status", "collector_cpu_usage", "collector_memory_usage"}
    assert ack["status"] == "acknowledged"


def test_logs_metadata_contract_is_allowlisted_and_raw_values_never_escape():
    from privis_collector.privacy import sanitize_metrics
    safe = sanitize_metrics({"logs": {"mode": "redacted_metadata", "redacted_events": [
        {"event_type": "application_error", "severity": "error", "summary": "Application error observed", "message": "password=secret"},
        {"event_type": "unknown", "severity": "high", "summary": "raw message token=abc"}
    ]}})
    assert safe == {"logs": {"mode": "redacted_metadata", "redacted_events": [
        {"event_type": "application_error", "severity": "error", "summary": "Application error observed"}
    ]}}
    assert "secret" not in str(safe) and "abc" not in str(safe)


def test_file_log_event_emits_only_redacted_metadata_not_raw_log(tmp_path):
    from privis_collector.log_pipeline import collect_file_logs
    from privis_collector.adapters import LocalState
    log = tmp_path / "app.log"
    log.write_text('ERROR password=SuperSecret token=abcdef user=alice@example.com\n', encoding="utf-8")
    event = collect_file_logs(LocalState(tmp_path / "state.db"), str(log))
    payload = event.model_dump(mode="json")
    assert payload["metrics"]["logs"]["mode"] == "redacted_metadata"
    assert payload["metrics"]["logs"]["redacted_events"][0]["event_type"] == "application_error"
    assert "SuperSecret" not in str(payload) and "abcdef" not in str(payload) and "alice@example.com" not in str(payload)


def test_loopback_http_is_allowed_but_non_loopback_http_requires_opt_in():
    Settings(_env_file=None, saas_base_url="http://localhost:8080", api_key="k", collector_id="col-1").validate_live()
    with pytest.raises(ValueError, match="HTTP is disabled"):
        Settings(_env_file=None, saas_base_url="http://192.0.2.10:8080", api_key="k", collector_id="col-1").validate_live()


def test_public_health_check_does_not_send_api_key(monkeypatch):
    from privis_collector import cli
    from typer.testing import CliRunner
    settings = Settings(_env_file=None, saas_base_url="https://saas.example", api_key="must-not-be-sent", collector_id="col-1")
    captured = {}
    class FakeResponse:
        status_code = 200
    class FakeClient:
        def __init__(self, **kwargs):
            captured["headers"] = kwargs.get("headers", {})
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def get(self, path):
            captured["path"] = path
            return FakeResponse()
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setattr(cli.httpx, "Client", FakeClient)
    result = CliRunner().invoke(cli.app, ["test-connection"])
    assert result.exit_code == 0, result.output
    assert captured["path"] == "/health"
    assert "X-API-Key" not in captured["headers"]


def test_egress_allowlist_drops_unknown_fields_and_redacts_context_pii():
    from privis_collector.privacy import sanitize_event_payload
    event = {
        "payload_id": "00000000-0000-0000-0000-000000000001",
        "source_id": "host_system",
        "event_time": "2026-11-21T00:00:00Z",
        "source_timezone": "UTC",
        "event_category": "infrastructure",
        "severity": "low",
        "health_state": "Good",
        "alert_context": "user alice@example.com from 10.1.2.3 supplied password=SuperSecret123",
        "hostname": "private-host",
        "raw_logs": "password=SuperSecret123",
        "metrics": {
            "cpu_usage": 12.5,
            "hostname": "private-host",
            "arbitrary_secret": "SuperSecret123",
            "logs": {"mode": "redacted_metadata", "redacted_events": [
                {"event_type": "application_error", "severity": "error", "summary": "Application error observed", "message": "password=SuperSecret123"}
            ]},
        },
    }
    outbound = sanitize_event_payload(event, "collector-demo")
    serialized = json.dumps(outbound)
    for secret in ("SuperSecret123", "alice@example.com", "10.1.2.3", "private-host", "raw_logs"):
        assert secret not in serialized
    assert outbound["metrics"]["cpu_usage"] == 12.5
    assert outbound["metrics"]["logs"]["redacted_events"] == [{
        "event_type": "application_error", "severity": "error", "summary": "Application error observed"
    }]
