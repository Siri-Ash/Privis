import json
from pathlib import Path

from privis_collector.privacy import sanitize_event_payload, sanitize_context
from privis_collector.queue import DurableQueue
from privis_collector.security import EncryptedLogArchive


def test_outbound_drops_raw_and_pseudonymizes_source():
    event = {
        "payload_id": "abc",
        "source_id": "prod-db-01.internal",
        "event_time": "2026-11-21T00:00:00Z",
        "event_category": "application",
        "severity": "high",
        "alert_context": "login failed for alice@example.com password=VerySecret123 at 10.2.3.4",
        "metrics": {
            "cpu_usage": 12.5,
            "hostname": "prod-db-01.internal",
            "raw_logs": "password=VerySecret123",
            "logs": {"mode": "redacted_metadata", "redacted_events": [
                {"event_type": "application_error", "severity": "error", "summary": "Application error observed",
                 "message": "password=VerySecret123"}
            ]},
        },
        "raw_logs": "password=VerySecret123",
        "metadata": {"token": "abc"},
    }
    outbound = sanitize_event_payload(event, "collector-1")
    encoded = json.dumps(outbound)
    for forbidden in ["prod-db-01.internal", "VerySecret123", "alice@example.com", "10.2.3.4", "raw_logs", "hostname", "message"]:
        assert forbidden not in encoded
    assert outbound["source_id"].startswith("src_")
    assert outbound["metrics"]["cpu_usage"] == 12.5
    assert outbound["metrics"]["logs"]["redacted_events"][0] == {
        "event_type": "application_error", "severity": "error", "summary": "Application error observed"
    }


def test_context_scrubs_common_secret_families():
    value = "Bearer eyJabcdefgh.ijklmnop.qrstuvwx AKIA1234567890ABCDEF api_key=secret123 https://u:p@example.com"
    clean = sanitize_context(value)
    for secret in ["eyJabcdefgh", "AKIA1234567890ABCDEF", "secret123", "u:p@", "example.com"]:
        assert secret not in clean


def test_egress_audit_hash_chain_detects_tampering(tmp_path):
    queue = DurableQueue(tmp_path / "queue.sqlite3")
    queue.audit("p1", "before_send", {"metrics": {"cpu_usage": 1}})
    queue.audit("p1", "acknowledged", {"metrics": {"cpu_usage": 1}}, "accepted")
    valid, count, error = queue.verify_audit_chain()
    assert (valid, count, error) == (True, 2, None)
    with queue._connect() as db:
        db.execute("UPDATE egress_audit SET payload_json='{}' WHERE audit_id=1")
    valid, count, error = queue.verify_audit_chain()
    assert not valid
    assert "hash mismatch" in error


def test_raw_archive_is_encrypted_and_authentic(tmp_path):
    import base64, json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    archive = EncryptedLogArchive(tmp_path / "archive", tmp_path / "key.b64")
    raw = b"password=NeverSendThis token=secret"
    archive.append("/var/log/private.log", raw)
    files = list((tmp_path / "archive").glob("*.aesgcm.jsonl"))
    assert len(files) == 1
    line = json.loads(files[0].read_text().splitlines()[0])
    assert "NeverSendThis" not in files[0].read_text()
    metadata = base64.b64decode(line["metadata"])
    plaintext = AESGCM(archive.key).decrypt(base64.b64decode(line["nonce"]), base64.b64decode(line["ciphertext"]), metadata)
    assert plaintext == raw


def test_tcp_connectivity_probe_reports_latency_without_target_identity():
    import socket
    from privis_collector.adapters import collect_tcp_connectivity
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    event = collect_tcp_connectivity(f"127.0.0.1:{port}", timeout=1)
    listener.close()
    assert event is not None
    assert event.metrics["tcp_probe_success_count"] == 1
    outbound = sanitize_event_payload(event.model_dump(mode="json"), "collector-1")
    assert "127.0.0.1" not in json.dumps(outbound)
    assert "tcp_connect_latency_ms_avg" in outbound["metrics"]
