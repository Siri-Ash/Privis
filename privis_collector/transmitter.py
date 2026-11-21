import json, random, time
import httpx
from .client import SaaSClient, SaaSAPIError
from .config import Settings
from .queue import DurableQueue
from .privacy import sanitize_event_payload
from .security import load_or_create_key

RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}

def _encoded_size(obj):
    return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

def _make_batch(pending, max_bytes):
    selected = []
    for _, event in pending:
        candidate = selected + [event]
        if _encoded_size({"events": candidate}) > max_bytes:
            break
        selected = candidate
    if not selected and pending:
        raise ValueError("One event exceeds PRIVIS_MAX_REQUEST_BYTES; it remains queued")
    return selected

def _send_and_ack(client, queue, batch):
    counts = {"accepted": 0, "duplicates": 0, "rejected": 0}
    pseudonym_key = load_or_create_key(client.settings.queue_path.with_name("source_pseudonym.key"))
    for event in batch:
        # SaaS provisions this ID; tenant binding is resolved server-side from the API-key hash.
        outbound_event = sanitize_event_payload(event, client.settings.effective_collector_id, pseudonym_key)
        queue.audit(str(event.get("payload_id")), "before_send", outbound_event)
        expected_id = event.get("payload_id")
        try:
            result = client.send_telemetry(outbound_event)
        except SaaSAPIError as exc:
            if exc.status_code == 422:
                reason = str(exc)
                queue.reject(str(expected_id), reason)
                queue.audit(str(expected_id), "permanently_rejected", outbound_event, reason)
                counts["rejected"] += 1
                print(f"Rejected (HTTP 422; retained in rejected store): {expected_id} — {reason}")
                continue
            raise
        if not isinstance(result, dict):
            raise RuntimeError("Unexpected acknowledgement: expected a JSON object")
        status = result.get("status")
        payload_id = result.get("payload_id")
        if status not in {"accepted", "duplicate", "rejected"}:
            queue.audit(str(expected_id), "invalid_ack", outbound_event, "invalid_status")
            raise RuntimeError("Malformed SaaS acknowledgement status; retaining queued event")
        if not isinstance(payload_id, str) or payload_id != expected_id:
            queue.audit(str(expected_id), "invalid_ack", outbound_event, "payload_id_mismatch")
            raise RuntimeError("SaaS acknowledgement payload_id does not match request; retaining queued event")
        queue.audit(str(event.get("payload_id")), "acknowledged", outbound_event, status)
        if status in {"accepted", "duplicate"}:
            queue.acknowledge([payload_id])
            counts["accepted" if status == "accepted" else "duplicates"] += 1
        else:
            reason = result.get("message") or "SaaS rejected this event"
            queue.reject(str(payload_id), str(reason))
            counts["rejected"] += 1
            print(f"Rejected and retained in rejected store: {payload_id} — {reason}")
    return counts

def flush_once(settings: Settings, queue: DurableQueue, dry_run=False, transport=None):
    pending = queue.pending(settings.max_events_per_request)
    if not pending:
        print("Queue empty; nothing to send.")
        return {"accepted": 0, "duplicates": 0, "rejected": 0, "remaining": 0, "rejected_total": queue.rejected_count()}
    batch = _make_batch(pending, settings.max_request_bytes)
    if dry_run:
        print("\\n".join(json.dumps(event, indent=2, ensure_ascii=False) for event in batch))
        return {"dry_run": len(batch), "remaining": queue.count()}
    client = SaaSClient(settings, transport=transport)
    try:
        counts = _send_and_ack(client, queue, batch)
    finally:
        client.close()
    remaining = queue.pending_count()
    print(f"Accepted: {counts['accepted']} | Duplicates: {counts['duplicates']} | Rejected: {counts['rejected']} | Remaining queue: {remaining}")
    return {**counts, "remaining": remaining, "rejected_total": queue.rejected_count()}

def send_with_retry(settings: Settings, queue: DurableQueue, max_attempts=5):
    attempt = 0
    while True:
        try:
            return flush_once(settings, queue)
        except SaaSAPIError as exc:
            if exc.status_code not in RETRYABLE_STATUS or attempt >= max_attempts - 1:
                raise
            delay = exc.retry_after if exc.status_code == 429 and exc.retry_after is not None else min(60, 2 ** attempt) + random.uniform(0, 0.5)
        except (httpx.TimeoutException, httpx.NetworkError):
            if attempt >= max_attempts - 1:
                raise
            delay = min(60, 2 ** attempt) + random.uniform(0, 0.5)
        attempt += 1
        print(f"Temporary transmission failure; retry {attempt}/{max_attempts - 1} in {delay:.1f}s")
        time.sleep(min(delay, 300))
