"""Customer-controlled AES-256-GCM encryption for locally collected log bundles."""
from __future__ import annotations
import base64, json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM



def _secure_local_path(path: Path, is_directory: bool) -> None:
    """Apply restrictive local ACLs; fail closed on Windows if ACL setup fails."""
    import subprocess
    if os.name == "nt":
        target = str(path)
        account = os.environ.get("USERNAME", "")
        grants = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]
        if account:
            grants.append(f"{account}:(OI)(CI)F")
        cmd = ["icacls", target, "/inheritance:r", "/grant:r", *grants]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise PermissionError(f"Could not apply restrictive Windows ACL to {path}: {result.stderr.strip()}")
    else:
        os.chmod(path, 0o700 if is_directory else 0o600)


def generate_master_key() -> str:
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")


def load_or_create_key(path: str | Path, configured_key: str = "") -> str:
    if configured_key:
        raw = base64.b64decode(configured_key, validate=True)
        if len(raw) != 32:
            raise ValueError("PRIVIS_MASTER_KEY_B64 must decode to exactly 32 bytes")
        return configured_key
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _secure_local_path(path.parent, is_directory=True)
    if path.exists():
        key = path.read_text(encoding="ascii").strip()
        raw = base64.b64decode(key, validate=True)
        if len(raw) != 32:
            raise ValueError("Stored collector encryption key is invalid")
        _secure_local_path(path, is_directory=False)
        return key
    key = generate_master_key()
    path.write_text(key, encoding="ascii")
    _secure_local_path(path, is_directory=False)
    return key


def encrypt_logs_for_egress(entries: list, b64_master_key: str, key_id: str) -> dict:
    key = base64.b64decode(b64_master_key, validate=True)
    if len(key) != 32:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    nonce = os.urandom(12)
    plaintext = json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return {"mode": "client_encrypted", "algorithm": "AES-256-GCM", "key_id": key_id,
            "nonce_iv": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii")}

class EncryptedLogArchive:
    """Append-only local AES-256-GCM archive. Nothing from this archive enters the outbox."""
    def __init__(self, directory: str | Path, key_path: str | Path, retention_days: int = 7, max_bytes: int = 536870912):
        from datetime import datetime, timezone, timedelta
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        _secure_local_path(self.directory, is_directory=True)
        self.key = base64.b64decode(load_or_create_key(key_path), validate=True)
        self.retention_days = max(1, int(retention_days))
        self.max_bytes = max(1024 * 1024, int(max_bytes))
        self._datetime = datetime
        self._timezone = timezone
        self._timedelta = timedelta

    def append(self, source: str, data: bytes) -> None:
        if not data:
            return
        import json
        from datetime import datetime, timezone
        nonce = os.urandom(12)
        import hashlib
        source_tag = hashlib.sha256(str(source).encode("utf-8", errors="replace")).hexdigest()[:20]
        metadata = json.dumps({"source_tag": source_tag, "captured_at": datetime.now(timezone.utc).isoformat()}, separators=(",", ":")).encode()
        ciphertext = AESGCM(self.key).encrypt(nonce, data, metadata)
        envelope = json.dumps({"metadata": base64.b64encode(metadata).decode(), "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ciphertext).decode()}, separators=(",", ":")) + "\n"
        day = datetime.now(timezone.utc).strftime("%Y%m%d")
        target = self.directory / f"logs-{day}.aesgcm.jsonl"
        encoded = envelope.encode("ascii")
        if self._total_bytes() + len(encoded) > self.max_bytes:
            self.prune(force_bytes=True, target_bytes=max(0, self.max_bytes - len(encoded)))
            if self._total_bytes() + len(encoded) > self.max_bytes:
                raise OSError("Encrypted local log archive reached its configured size limit")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            with os.fdopen(fd, "ab") as stream:
                stream.write(encoded); stream.flush(); os.fsync(stream.fileno())
        except Exception:
            raise
        self.prune()

    def _total_bytes(self) -> int:
        return sum(p.stat().st_size for p in self.directory.glob("logs-*.aesgcm.jsonl") if p.is_file())

    def prune(self, force_bytes: bool = False, target_bytes: int | None = None) -> None:
        from datetime import datetime, timezone, timedelta
        cutoff = datetime.now(timezone.utc) - timedelta(days=self.retention_days)
        files = sorted(self.directory.glob("logs-*.aesgcm.jsonl"), key=lambda p: p.stat().st_mtime)
        for path in files:
            expired = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc) < cutoff
            over = force_bytes and self._total_bytes() > (target_bytes if target_bytes is not None else self.max_bytes)
            if expired or over:
                path.unlink(missing_ok=True)
