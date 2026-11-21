import json, sqlite3, hashlib
from pathlib import Path
from datetime import datetime, timezone
from .models import TelemetryEvent

class DurableQueue:
    """Local SQLite outbox; events are removed only after explicit SaaS acknowledgement."""
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS egress_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL, stage TEXT NOT NULL, payload_json TEXT NOT NULL,
                result TEXT, previous_hash TEXT, record_hash TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS telemetry_outbox (
                payload_id TEXT PRIMARY KEY, body_json TEXT NOT NULL, created_at TEXT NOT NULL,
                delivery_state TEXT NOT NULL DEFAULT 'pending', rejection_reason TEXT)""")
            audit_columns = {row[1] for row in db.execute("PRAGMA table_info(egress_audit)")}
            if "previous_hash" not in audit_columns:
                db.execute("ALTER TABLE egress_audit ADD COLUMN previous_hash TEXT")
            if "record_hash" not in audit_columns:
                db.execute("ALTER TABLE egress_audit ADD COLUMN record_hash TEXT")
            # Backfill legacy audit rows into a verifiable chain during one-time migration.
            legacy_rows = db.execute("""SELECT audit_id, payload_id, recorded_at, stage, payload_json, result,
                                        previous_hash, record_hash FROM egress_audit ORDER BY audit_id""").fetchall()
            previous = "0" * 64
            for audit_id, payload_id, recorded_at, stage, payload_json, result, prev_hash, rec_hash in legacy_rows:
                if rec_hash:
                    previous = rec_hash
                    continue
                material = json.dumps({"payload_id": payload_id, "recorded_at": recorded_at, "stage": stage,
                                       "payload_json": payload_json, "result": result, "previous_hash": previous},
                                      separators=(",", ":"), sort_keys=True)
                rec_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
                db.execute("UPDATE egress_audit SET previous_hash=?, record_hash=? WHERE audit_id=?",
                           (previous, rec_hash, audit_id))
                previous = rec_hash
            columns = {row[1] for row in db.execute("PRAGMA table_info(telemetry_outbox)")}
            if "delivery_state" not in columns:
                db.execute("ALTER TABLE telemetry_outbox ADD COLUMN delivery_state TEXT NOT NULL DEFAULT 'pending'")
            if "rejection_reason" not in columns:
                db.execute("ALTER TABLE telemetry_outbox ADD COLUMN rejection_reason TEXT")
            # Repair only the known legacy category that the SaaS rejects.
            # Preserve payload_id, timestamps, metrics, and every other field.
            rows = db.execute("SELECT payload_id, body_json FROM telemetry_outbox WHERE delivery_state='pending'").fetchall()
            for payload_id, body_json in rows:
                try:
                    body = json.loads(body_json)
                except (TypeError, json.JSONDecodeError):
                    continue
                if body.get("event_category") == "collector_health":
                    body["event_category"] = "infrastructure"
                    db.execute(
                        "UPDATE telemetry_outbox SET body_json=? WHERE payload_id=?",
                        (json.dumps(body, separators=(",", ":")), payload_id),
                    )

        try:
            import os
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=20)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def enqueue(self, event: TelemetryEvent):
        body = event.model_dump(mode="json")
        with self._connect() as db:
            db.execute("INSERT OR IGNORE INTO telemetry_outbox(payload_id, body_json, created_at) VALUES (?, ?, ?)",
                (str(event.payload_id), json.dumps(body, separators=(",", ":")), datetime.now(timezone.utc).isoformat()))

    def pending(self, limit: int):
        with self._connect() as db:
            rows = db.execute("SELECT payload_id, body_json FROM telemetry_outbox WHERE delivery_state='pending' ORDER BY created_at LIMIT ?", (limit,)).fetchall()
        return [(pid, json.loads(body)) for pid, body in rows]

    def acknowledge(self, payload_ids: list[str]):
        if payload_ids:
            with self._connect() as db:
                db.executemany("DELETE FROM telemetry_outbox WHERE payload_id=?", [(pid,) for pid in payload_ids])

    def reject(self, payload_id: str, reason: str):
        """Move a permanently rejected event out of the retry queue without deleting it."""
        with self._connect() as db:
            db.execute("UPDATE telemetry_outbox SET delivery_state='rejected', rejection_reason=? WHERE payload_id=?",
                       (str(reason)[:2000], payload_id))

    def rejected(self, limit: int = 100):
        with self._connect() as db:
            rows = db.execute("SELECT payload_id, body_json, created_at, rejection_reason FROM telemetry_outbox WHERE delivery_state='rejected' ORDER BY created_at LIMIT ?", (limit,)).fetchall()
        return [{"payload_id": r[0], "event": json.loads(r[1]), "created_at": r[2], "reason": r[3]} for r in rows]

    def pending_count(self):
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM telemetry_outbox WHERE delivery_state='pending'").fetchone()[0]

    def rejected_count(self):
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM telemetry_outbox WHERE delivery_state='rejected'").fetchone()[0]

    def retry_rejected(self, payload_id: str):
        """Explicitly return one retained rejected event to the delivery queue."""
        with self._connect() as db:
            cursor = db.execute("UPDATE telemetry_outbox SET delivery_state='pending', rejection_reason=NULL WHERE payload_id=? AND delivery_state='rejected'", (payload_id,))
            return cursor.rowcount == 1

    def audit(self, payload_id: str, stage: str, payload: dict, result: str | None = None):
        """Persist exact sanitized payload with a tamper-evident hash chain."""
        recorded_at = datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
        with self._connect() as db:
            row = db.execute("SELECT record_hash FROM egress_audit ORDER BY audit_id DESC LIMIT 1").fetchone()
            previous_hash = row[0] if row and row[0] else "0" * 64
            material = json.dumps({"payload_id": payload_id, "recorded_at": recorded_at, "stage": stage,
                                   "payload_json": payload_json, "result": result, "previous_hash": previous_hash},
                                  separators=(",", ":"), sort_keys=True)
            record_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
            db.execute("""INSERT INTO egress_audit
                (payload_id, recorded_at, stage, payload_json, result, previous_hash, record_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (payload_id, recorded_at, stage, payload_json, result, previous_hash, record_hash))
            # Keep a rolling 10,000-record proof window. The first retained row carries
            # the prior hash as its chain anchor; all subsequent links are verified.
            db.execute("DELETE FROM egress_audit WHERE audit_id NOT IN (SELECT audit_id FROM egress_audit ORDER BY audit_id DESC LIMIT 10000)")

    def audit_rows(self, limit: int = 100):
        with self._connect() as db:
            rows = db.execute("SELECT payload_id, recorded_at, stage, payload_json, result FROM egress_audit ORDER BY audit_id DESC LIMIT ?", (limit,)).fetchall()
        return [{"payload_id": r[0], "recorded_at": r[1], "stage": r[2], "payload": json.loads(r[3]), "result": r[4]} for r in rows]

    def audit_count(self):
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM egress_audit").fetchone()[0]

    def count(self):
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM telemetry_outbox").fetchone()[0]

    def verify_audit_chain(self):
        """Return (valid, checked_rows, error) for the local egress evidence chain."""
        with self._connect() as db:
            rows = db.execute("""SELECT payload_id, recorded_at, stage, payload_json, result,
                                 previous_hash, record_hash FROM egress_audit ORDER BY audit_id""").fetchall()
        previous = rows[0][5] if rows else "0" * 64
        for index, row in enumerate(rows, 1):
            payload_id, recorded_at, stage, payload_json, result, stored_previous, stored_hash = row
            if not stored_hash or (index > 1 and stored_previous != previous):
                return False, index, f"chain link mismatch at row {index}"
            material = json.dumps({"payload_id": payload_id, "recorded_at": recorded_at, "stage": stage,
                                   "payload_json": payload_json, "result": result, "previous_hash": stored_previous},
                                  separators=(",", ":"), sort_keys=True)
            actual = hashlib.sha256(material.encode("utf-8")).hexdigest()
            if actual != stored_hash:
                return False, index, f"record hash mismatch at row {index}"
            previous = stored_hash
        return True, len(rows), None
