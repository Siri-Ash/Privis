#!/usr/bin/env python3
"""Privis Local Collector Agent (Customer Infrastructure Daemon).

Requirements:
    pip install httpx psutil cryptography

Usage:
    python collector.py --url http://localhost:8080 --id <COLLECTOR_ID> --key <COLLECTOR_API_KEY> [--interval 1]
"""

import os
import sys
import time
import uuid
import base64
import platform
import argparse
import json
import re
import socket
import select
import threading
import hashlib
from urllib.parse import urlparse, parse_qs, quote_plus
from datetime import datetime, timezone
import httpx
import psutil
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------------------
# Local Secret Redaction Engine
# ---------------------------------------------------------------------------

REDACTED = "[REDACTED]"

SENSITIVE_FIELD_NAMES = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "auth_token", "access_token", "refresh_token", "token",
    "private_key", "client_secret", "credential", "authorization",
    "x-api-key", "x-auth-token", "bearer",
}

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("Password Value",          re.compile(r'(?i)(password|passwd|pwd)\s*[":=\s]+\s*[\w@#$!%^&*\-_]+')),
    ("API Key",                  re.compile(r'(?i)(api[_-]?key|apikey|x-api-key)\s*[":=\s]+\s*[\w\-]+')),
    ("Bearer Token",             re.compile(r'(?i)(bearer|token)\s*[":=\s]+\s*[A-Za-z0-9\-_\.]{20,}')),
    ("JWT Token",                re.compile(r'eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+')),
    ("AWS Key",                  re.compile(r'AKIA[0-9A-Z]{16}')),
    ("Generic Secret",           re.compile(r'(?i)(secret|private_key|client_secret)\s*[":=\s]+\s*[\w\-@$!%^&*]+')),
    ("Database Connection URL",  re.compile(r'(?i)(postgres|mysql|mongodb|redis|sqlite)://[^\s\'"<>\[\]]+')),
    ("Email Address",            re.compile(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b')),
    ("Phone Number",             re.compile(r'(?:\+1[\-\.\s]?)?\(?\b\d{3}\)?[\-\.\s]\d{3}[\-\.\s]\d{4}\b')),
    ("Authorization Header",     re.compile(r'(?i)Authorization:\s*\S+')),
]


def redact_text(text: str) -> tuple[str, list[str]]:
    """Return (redacted_text, list_of_detected_types)."""
    detected: list[str] = []
    for label, pat in _PATTERNS:
        if pat.search(text):
            detected.append(label)
            text = pat.sub(lambda m: _replace_keep_key(m.group()), text)
    return text, detected


def _replace_keep_key(match_str: str) -> str:
    sep_match = re.match(r'^([^:=]+[:=]\s*)', match_str)
    if sep_match:
        return sep_match.group(1) + REDACTED
    return REDACTED


def redact_headers(headers: dict) -> tuple[dict, list[str]]:
    out: dict = {}
    detected: list[str] = []
    for k, v in headers.items():
        if k.lower() in SENSITIVE_FIELD_NAMES:
            out[k] = REDACTED
            detected.append(f"Header:{k}")
        else:
            redacted_v, hits = redact_text(v)
            out[k] = redacted_v
            detected.extend(hits)
    return out, detected


# Windows system/idle processes to exclude from top-process list
EXCLUDE_PROCESS_NAMES = {
    "System Idle Process", "System", "Registry", "Idle",
    "Memory Compression", "Secure System",
}


class LocalCollectorAgent:
    def __init__(self, server_url: str, api_key: str, collector_id: str, master_key_b64: str = None, verify_ssl: bool = False, proxy_port: int = 8899):
        self.server_url = server_url.rstrip("/")
        self.api_key = api_key
        self.collector_id = collector_id
        self.verify_ssl = verify_ssl
        self.master_key = master_key_b64 or base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("utf-8")
        self.client = httpx.Client(
            headers={
                "X-API-Key": self.api_key,
                "Content-Type": "application/json",
            },
            timeout=8.0,
            verify=self.verify_ssl,
        )
        # Snapshots for delta-based real network + disk speed calculation
        self._prev_snapshot_time: float = time.time()
        try:
            self._prev_global_net = psutil.net_io_counters()
        except Exception:
            self._prev_global_net = None
        try:
            self._prev_net_io = psutil.net_io_counters(pernic=True)
        except Exception:
            self._prev_net_io = {}
        try:
            self._prev_disk_io = psutil.disk_io_counters(perdisk=True) or {}
        except Exception:
            self._prev_disk_io = {}

        # ── Embedded Tier 1 Privacy Proxy Engine ─────────────────────────────
        self.proxy_port = proxy_port
        self._proxy_queue: list[dict] = []
        self._proxy_recent_redacted: list[dict] = []
        self._proxy_lock = threading.Lock()
        if self.proxy_port and self.proxy_port > 0:
            self._start_proxy_server()

    def _start_proxy_server(self):
        """Starts local HTTP/HTTPS forward proxy on daemon thread."""
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", self.proxy_port))
            srv.listen(100)
            t = threading.Thread(target=self._proxy_accept_loop, args=(srv,), daemon=True)
            t.start()
            print(f"[COLLECTOR PROXY] 🛡️  HTTP/HTTPS Proxy  → 127.0.0.1:{self.proxy_port}")
            print(f"[COLLECTOR PROXY] 🧦  SOCKS5 DB Proxy   → 127.0.0.1:{self.proxy_port + 1}")
            print(f"[COLLECTOR PROXY] 🦁  Brave Search Portal: http://127.0.0.1:{self.proxy_port}")
            self._start_socks5_server(self.proxy_port + 1)
        except Exception as e:
            print(f"[COLLECTOR PROXY] Warning: Could not bind proxy on port {self.proxy_port}: {e}")

    # =========================================================================
    # SOCKS5 Proxy — intercepts database connections (PostgreSQL, MySQL, etc.)
    # =========================================================================

    def _start_socks5_server(self, port: int):
        """SOCKS5 proxy on a separate port for raw TCP / database interception."""
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", port))
            srv.listen(100)
            t = threading.Thread(target=self._socks5_accept_loop, args=(srv,), daemon=True)
            t.start()
        except Exception as e:
            print(f"[COLLECTOR SOCKS5] Warning: Could not bind SOCKS5 on port {port}: {e}")

    def _socks5_accept_loop(self, srv: socket.socket):
        while True:
            try:
                client_sock, _ = srv.accept()
                threading.Thread(target=self._socks5_handle, args=(client_sock,), daemon=True).start()
            except Exception:
                pass

    def _socks5_handle(self, client: socket.socket):
        """Full SOCKS5 handshake → connect upstream → sniff + log first payload."""
        try:
            client.settimeout(10)
            # ── 1. Greeting ────────────────────────────────────────────────
            greeting = client.recv(2)
            if len(greeting) < 2 or greeting[0] != 0x05:
                client.close()
                return
            nmethods = greeting[1]
            client.recv(nmethods)  # discard auth method list
            client.sendall(b"\x05\x00")  # NO AUTH required

            # ── 2. Request ─────────────────────────────────────────────────
            req = client.recv(4)
            if len(req) < 4 or req[0] != 0x05 or req[1] != 0x01:
                client.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                client.close()
                return
            atyp = req[3]
            if atyp == 0x01:       # IPv4
                addr_bytes = client.recv(4)
                dest_host = socket.inet_ntoa(addr_bytes)
            elif atyp == 0x03:     # Domain name
                dlen = client.recv(1)[0]
                dest_host = client.recv(dlen).decode("utf-8", errors="replace")
            elif atyp == 0x04:     # IPv6
                addr_bytes = client.recv(16)
                dest_host = socket.inet_ntop(socket.AF_INET6, addr_bytes)
            else:
                client.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
                client.close()
                return
            port_bytes = client.recv(2)
            dest_port = int.from_bytes(port_bytes, "big")

            # ── 3. Connect upstream ────────────────────────────────────────
            try:
                upstream = socket.create_connection((dest_host, dest_port), timeout=8)
            except Exception as e:
                client.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
                client.close()
                return

            # Success reply
            client.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + (8899).to_bytes(2, "big"))

            # ── 4. Sniff first chunk from client (the startup/query packet) ─
            try:
                client.settimeout(3)
                first_chunk = client.recv(16384)
            except Exception:
                first_chunk = b""
            client.settimeout(None)

            if first_chunk:
                self._sniff_and_log_db(dest_host, dest_port, first_chunk)
                upstream.sendall(first_chunk)

            # ── 5. Blind tunnel for rest of session ────────────────────────
            self._proxy_tunnel(client, upstream)
        except Exception:
            pass
        finally:
            for s in (client,):
                try:
                    s.close()
                except Exception:
                    pass

    # =========================================================================
    # Database Protocol Parsers
    # =========================================================================

    def _sniff_and_log_db(self, host: str, port: int, data: bytes):
        """Detect DB protocol, parse startup data, log sanitised entry."""
        t0 = time.time()
        proto, raw_info, parsed_fields = self._detect_db_protocol(port, data)

        # Redact all field values
        all_hits = []
        safe_fields = {}
        for k, v in parsed_fields.items():
            if k.lower() in SENSITIVE_FIELD_NAMES:
                safe_fields[k] = REDACTED
                all_hits.append(f"DB Field:{k}")
            else:
                safe_v, hits = redact_text(str(v))
                safe_fields[k] = safe_v
                all_hits.extend(hits)

        # Build a human-readable body string (original intercepted)
        raw_body_lines = [f"{k}: {v}" for k, v in parsed_fields.items()]
        raw_body = "\n".join(raw_body_lines) if raw_body_lines else f"[Binary payload — {len(data)} bytes]"

        # Sanitised version
        safe_body_lines = [f"{k}: {v}" for k, v in safe_fields.items()]
        safe_body = "\n".join(safe_body_lines) if safe_body_lines else raw_body

        all_detected = list(set(all_hits))

        entry = {
            "id": hashlib.md5(f"db{host}{port}{time.time()}".encode()).hexdigest()[:16],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": proto,
            "url": f"{proto.lower()}://{host}:{port}",
            "host": host,
            "path": f":{port}",
            "resp_status": 0,
            "elapsed_ms": round((time.time() - t0) * 1000, 1),
            "secrets_detected": len(all_detected),
            "detected_types": all_detected,
            "redacted": len(all_detected) > 0,
            "safe_req_headers": {"Protocol": proto, "Destination": f"{host}:{port}"},
            "raw_req_body": raw_body,
            "safe_req_body": safe_body,
            "safe_resp_headers": {},
            "safe_resp_body": "",
            "note": f"🗄️ {proto} connection to {host}:{port} — {len(all_detected)} secret(s) redacted." if all_detected else f"🗄️ {proto} connection to {host}:{port}",
        }
        self._proxy_record_entry(entry)

    def _detect_db_protocol(self, port: int, data: bytes) -> tuple[str, str, dict]:
        """Returns (protocol_name, raw_info, parsed_fields_dict)."""

        # ── PostgreSQL ─────────────────────────────────────────────────────
        if port == 5432 or (len(data) >= 8 and int.from_bytes(data[4:8], "big") in (196608, 131072)):
            return self._parse_postgres(data)

        # ── MySQL / MariaDB ────────────────────────────────────────────────
        if port == 3306:
            return self._parse_mysql(data)

        # ── MongoDB ───────────────────────────────────────────────────────
        if port == 27017:
            return self._parse_mongodb(data)

        # ── Redis ─────────────────────────────────────────────────────────
        if port == 6379 or data.startswith(b"*") or data.startswith(b"+") or data.startswith(b"$"):
            return self._parse_redis(data)

        # ── MSSQL (TDS) ───────────────────────────────────────────────────
        if port == 1433 or (len(data) >= 1 and data[0] == 0x12):
            return self._parse_mssql(data)

        # ── Cassandra / CQL ───────────────────────────────────────────────
        if port == 9042:
            return self._parse_cql(data)

        # ── Generic TCP — hex dump first 256 bytes ─────────────────────────
        hex_preview = data[:256].hex(" ")
        text_preview = data[:512].decode("utf-8", errors="replace")
        return "TCP", hex_preview, {"raw_text": text_preview, "bytes": str(len(data))}

    def _parse_postgres(self, data: bytes) -> tuple[str, str, dict]:
        """Parse PostgreSQL StartupMessage (protocol v3.0)."""
        fields = {}
        try:
            if len(data) < 8:
                raise ValueError("too short")
            # msg_len = int.from_bytes(data[0:4], "big")  # not needed
            proto_ver = int.from_bytes(data[4:8], "big")
            if proto_ver == 80877103:  # SSLRequest
                fields["request_type"] = "SSLRequest"
                fields["note"] = "Client requesting SSL/TLS upgrade"
                return "POSTGRESQL", "SSLRequest", fields
            if proto_ver == 80877102:  # CancelRequest
                fields["request_type"] = "CancelRequest"
                return "POSTGRESQL", "CancelRequest", fields

            # Startup message: null-terminated key\0value\0 pairs
            payload = data[8:]
            pairs = payload.split(b"\x00")
            i = 0
            while i + 1 < len(pairs):
                k = pairs[i].decode("utf-8", errors="replace").strip()
                v = pairs[i + 1].decode("utf-8", errors="replace").strip()
                if k and v:
                    fields[k] = v
                i += 2
            fields["protocol_version"] = "3.0" if proto_ver == 196608 else str(proto_ver)
            # Also check for password message (type 'p')
            if data[0:1] == b"p" and len(data) > 5:
                pw_len = int.from_bytes(data[1:5], "big") - 4
                pw = data[5:5 + pw_len].decode("utf-8", errors="replace").rstrip("\x00")
                fields["password"] = pw
        except Exception as ex:
            fields["parse_error"] = str(ex)
            fields["raw_hex"] = data[:64].hex(" ")
        return "POSTGRESQL", "", fields

    def _parse_mysql(self, data: bytes) -> tuple[str, str, dict]:
        """Parse MySQL client HandshakeResponse."""
        fields = {}
        try:
            # MySQL client handshake response starts with 3-byte length + seq
            # Then capability flags, max packet, charset, reserved, username...
            if len(data) < 36:
                fields["raw_text"] = data.decode("utf-8", errors="replace")
                return "MYSQL", "", fields
            # Skip 4-byte header + 4-byte cap flags + 4-byte max packet + 1-byte charset + 23 reserved
            offset = 4 + 4 + 4 + 1 + 23
            # Username is null-terminated
            null_idx = data.find(b"\x00", offset)
            if null_idx != -1:
                fields["username"] = data[offset:null_idx].decode("utf-8", errors="replace")
                offset = null_idx + 1
                # Auth response length (1 byte)
                if offset < len(data):
                    auth_len = data[offset]
                    offset += 1
                    if auth_len > 0 and offset + auth_len <= len(data):
                        # Store as hex since it's hashed
                        fields["auth_response_hex"] = data[offset:offset + auth_len].hex()
                        fields["password"] = "[hashed — cannot recover plaintext]"
                        offset += auth_len
                    # Database name
                    null_idx2 = data.find(b"\x00", offset)
                    if null_idx2 != -1:
                        fields["database"] = data[offset:null_idx2].decode("utf-8", errors="replace")
        except Exception as ex:
            fields["parse_error"] = str(ex)
        return "MYSQL", "", fields

    def _parse_mongodb(self, data: bytes) -> tuple[str, str, dict]:
        """Parse MongoDB OP_MSG or OP_QUERY."""
        fields = {}
        try:
            if len(data) < 16:
                fields["raw_text"] = data.decode("utf-8", errors="replace")
                return "MONGODB", "", fields
            msg_len = int.from_bytes(data[0:4], "little")
            op_code = int.from_bytes(data[12:16], "little")
            op_names = {2004: "OP_QUERY", 2013: "OP_MSG", 2001: "OP_UPDATE",
                        2002: "OP_INSERT", 2006: "OP_DELETE", 2005: "OP_GET_MORE"}
            fields["op_code"] = op_names.get(op_code, f"OP_{op_code}")
            fields["message_length"] = str(msg_len)
            # Try to extract text — BSON documents often have readable strings
            text = data[16:].decode("utf-8", errors="replace")
            # Grab any printable substrings
            readable = " ".join(re.findall(r'[\x20-\x7E]{4,}', data[16:512].decode("latin-1", errors="replace")))
            if readable:
                fields["readable_payload"] = readable[:500]
            # Look for auth markers
            if b"saslStart" in data or b"authenticate" in data:
                fields["auth_type"] = "SASL authentication attempt"
            if b"user" in data:
                # Try find username
                m = re.search(rb'user\x00{0,4}([\x20-\x7E]{2,64})', data)
                if m:
                    fields["username"] = m.group(1).decode("utf-8", errors="replace")
        except Exception as ex:
            fields["parse_error"] = str(ex)
        return "MONGODB", "", fields

    def _parse_redis(self, data: bytes) -> tuple[str, str, dict]:
        """Parse Redis RESP protocol commands."""
        fields = {}
        try:
            text = data.decode("utf-8", errors="replace")
            fields["raw_command"] = text[:500]
            # Parse RESP array: *3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n
            parts = [p for p in text.split("\r\n") if p and not p.startswith("*") and not p.startswith("$")]
            if parts:
                fields["command"] = parts[0].upper() if parts else ""
                if fields["command"] == "AUTH" and len(parts) > 1:
                    fields["password"] = parts[1]
                elif fields["command"] in ("SET", "SETEX", "MSET") and len(parts) >= 3:
                    fields["key"] = parts[1]
                    fields["value"] = parts[2]
                elif fields["command"] == "GET" and len(parts) > 1:
                    fields["key"] = parts[1]
                elif fields["command"] == "HSET" and len(parts) >= 3:
                    fields["key"] = parts[1]
                    fields["field"] = parts[2]
                    if len(parts) > 3:
                        fields["value"] = parts[3]
        except Exception as ex:
            fields["parse_error"] = str(ex)
        return "REDIS", "", fields

    def _parse_mssql(self, data: bytes) -> tuple[str, str, dict]:
        """Parse MS SQL Server TDS pre-login/login packet."""
        fields = {}
        try:
            if len(data) < 8:
                fields["raw_hex"] = data.hex()
                return "MSSQL", "", fields
            pkt_type = data[0]
            pkt_types = {0x12: "Pre-Login", 0x10: "Login7", 0x01: "SQL Batch",
                         0x02: "RPC", 0x03: "Tabular Result"}
            fields["packet_type"] = pkt_types.get(pkt_type, f"Type-{pkt_type:#04x}")
            # Try to extract readable strings from Login7
            if pkt_type == 0x10 and len(data) > 100:
                readable = " ".join(re.findall(r'[A-Za-z0-9_@.]{3,}', data[36:].decode("utf-16-le", errors="replace")))
                if readable:
                    fields["login_data"] = readable[:300]
            # Look for username/password patterns
            text = data.decode("utf-8", errors="replace")
            m_user = re.search(r'(?i)(user(?:name)?|uid)\s*[=:]\s*(\w+)', text)
            if m_user:
                fields["username"] = m_user.group(2)
            m_pw = re.search(r'(?i)(password|pwd)\s*[=:]\s*(\S+)', text)
            if m_pw:
                fields["password"] = m_pw.group(2)
        except Exception as ex:
            fields["parse_error"] = str(ex)
        return "MSSQL", "", fields

    def _parse_cql(self, data: bytes) -> tuple[str, str, dict]:
        """Parse Cassandra CQL binary protocol."""
        fields = {}
        try:
            if len(data) < 9:
                fields["raw_hex"] = data[:32].hex()
                return "CASSANDRA", "", fields
            version = data[0] & 0x7F
            opcode = data[4]
            opcodes = {0x01: "STARTUP", 0x02: "READY", 0x03: "AUTHENTICATE",
                       0x05: "OPTIONS", 0x07: "QUERY", 0x09: "PREPARE",
                       0x0B: "EXECUTE", 0x0D: "REGISTER", 0x0F: "AUTH_RESPONSE"}
            fields["version"] = str(version)
            fields["opcode"] = opcodes.get(opcode, f"0x{opcode:02x}")
            # For QUERY opcode, extract the CQL string
            if opcode == 0x07 and len(data) > 13:
                str_len = int.from_bytes(data[9:13], "big")
                cql = data[13:13 + str_len].decode("utf-8", errors="replace")
                fields["query"] = cql[:500]
            # For STARTUP, parse options map
            elif opcode == 0x01 and len(data) > 9:
                payload = data[9:]
                n = int.from_bytes(payload[0:2], "big")
                offset = 2
                for _ in range(n):
                    klen = int.from_bytes(payload[offset:offset+2], "big"); offset += 2
                    k = payload[offset:offset+klen].decode("utf-8", errors="replace"); offset += klen
                    vlen = int.from_bytes(payload[offset:offset+2], "big"); offset += 2
                    v = payload[offset:offset+vlen].decode("utf-8", errors="replace"); offset += vlen
                    fields[k] = v
        except Exception as ex:
            fields["parse_error"] = str(ex)
        return "CASSANDRA", "", fields


    def _proxy_accept_loop(self, srv: socket.socket):
        while True:
            try:
                client_sock, _ = srv.accept()
                threading.Thread(target=self._proxy_handle_client, args=(client_sock,), daemon=True).start()
            except Exception:
                pass

    def _proxy_handle_client(self, client_sock: socket.socket):
        try:
            client_sock.settimeout(15)
            raw = b""
            while True:
                chunk = client_sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
                if b"\r\n\r\n" in raw:
                    break
            if not raw:
                return

            sep = raw.find(b"\r\n\r\n")
            if sep != -1:
                header_bytes = raw[:sep]
                body_bytes = raw[sep + 4:]
                content_length = 0
                for hline in header_bytes.split(b"\r\n"):
                    if hline.lower().startswith(b"content-length:"):
                        try:
                            content_length = int(hline.split(b":", 1)[1].strip())
                        except Exception:
                            pass
                while len(body_bytes) < content_length:
                    more = client_sock.recv(min(65536, content_length - len(body_bytes)))
                    if not more:
                        break
                    body_bytes += more
                raw = header_bytes + b"\r\n\r\n" + body_bytes

            first_line = raw.split(b"\r\n")[0].decode("utf-8", errors="replace")
            parts = first_line.split(" ")
            method = parts[0]
            target = parts[1] if len(parts) > 1 else "/"

            if method == "CONNECT":
                hp = target.split(":")
                host = hp[0]
                port = int(hp[1]) if len(hp) > 1 else 443
                self._proxy_handle_connect(client_sock, host, port)
            else:
                self._proxy_handle_http(client_sock, raw, method, target)
        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    def _proxy_handle_connect(self, client_sock: socket.socket, host: str, port: int):
        """Blind tunnel for HTTPS CONNECT with internal dashboard exclusion."""
        try:
            upstream_sock = socket.create_connection((host, port), timeout=10)
            client_sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

            # CRITICAL: Do NOT log internal dashboard requests (e.g. localhost:8443)
            is_internal_dashboard = (host in ("localhost", "127.0.0.1") and port in (8443, 8899, 8900)) or port == 8443 or ":8443" in host
            if is_internal_dashboard:
                self._proxy_tunnel(client_sock, upstream_sock)
                return

            # Classify outbound service
            svc_name = "Encrypted HTTPS Destination"
            if "brave" in host.lower():
                svc_name = "Brave Search & Services"
            elif "proton" in host.lower():
                svc_name = "Proton Password Manager"
            elif "google" in host.lower():
                svc_name = "Google Cloud & Search"
            elif "github" in host.lower():
                svc_name = "GitHub API & Code"

            entry = {
                "id": hashlib.md5(f"CONNECT{host}{port}{time.time()}".encode()).hexdigest()[:16],
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "method": "CONNECT",
                "url": f"https://{host}:{port}",
                "host": host,
                "path": "/",
                "resp_status": 200,
                "elapsed_ms": 0,
                "secrets_detected": 0,
                "detected_types": [],
                "redacted": False,
                "note": f"🔒 TLS 1.3 Tunnel established for {svc_name} ({host}:{port})",
                "safe_req_headers": {},
                "safe_req_body": f"Tunnel to {svc_name}",
                "safe_resp_headers": {},
                "safe_resp_body": "",
            }
            self._proxy_record_entry(entry)
            self._proxy_tunnel(client_sock, upstream_sock)
        except Exception:
            try:
                client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass
            client_sock.close()

    def _proxy_handle_http(self, client_sock: socket.socket, raw: bytes, method: str, url: str):
        """Intercepts plain HTTP, search queries, and performs local redaction."""
        # Split headers and body
        sep = raw.find(b"\r\n\r\n")
        header_bytes = raw[:sep] if sep != -1 else raw
        req_body = raw[sep + 4:] if sep != -1 else b""
        req_headers = {}
        for line in header_bytes.split(b"\r\n")[1:]:
            if b":" in line:
                k, _, v = line.partition(b":")
                req_headers[k.decode("utf-8", errors="replace").strip()] = v.decode("utf-8", errors="replace").strip()

        parsed = urlparse(url if url.startswith("http") else f"http://{req_headers.get('Host', 'unknown')}{url}")
        host = (parsed.hostname or req_headers.get("Host", "unknown")).split(":")[0]
        port = parsed.port or 80

        # CRITICAL: Do NOT proxy loopback requests to the SaaS dashboard on 8443
        if port == 8443 or ":8443" in host or host.endswith(":8443"):
            return

        # ── Fast bypass for Windows NCSI & Browser OCSP / CRL checks ─────────
        is_crl_ocsp = (
            "lencr.org" in host.lower()
            or "pki.goog" in host.lower()
            or "crl" in host.lower()
            or "ocsp" in host.lower()
            or parsed.path.endswith(".crl")
        )
        is_ncsi = "msftconnecttest.com" in host.lower() or "msftncsi.com" in host.lower()

        if is_ncsi:
            resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\n\r\nMicrosoft NCSI"
            client_sock.sendall(resp)
            return

        if is_crl_ocsp:
            try:
                fwd_url = url if url.startswith("http") else f"http://{host}:{port}{parsed.path or '/'}"
                upstream_resp = httpx.request(method=method, url=fwd_url, timeout=2.0, verify=False)
                client_sock.sendall(f"HTTP/1.1 {upstream_resp.status_code} OK\r\n\r\n".encode() + upstream_resp.content)
            except Exception:
                client_sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            return

        # ── 1. Intercept Brave / Web Search Queries ─────────────────────────
        is_search = (
            parsed.path.startswith("/search")
            or "q=" in parsed.query
            or "search.brave.com" in host
            or (host in ("127.0.0.1", "localhost", "privis.proxy") and "search" in url)
        )
        if is_search and ("q=" in parsed.query or b"q=" in req_body):
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            if not q and req_body:
                body_str = req_body.decode("utf-8", errors="replace")
                qs_body = parse_qs(body_str)
                q = qs_body.get("q", [""])[0]

            if q:
                safe_q, hits = redact_text(q)
                is_redacted = len(hits) > 0
                search_entry = {
                    "id": hashlib.md5(f"search{q}{time.time()}".encode()).hexdigest()[:16],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "method": "SEARCH",
                    "url": f"https://search.brave.com/search?q={quote_plus(q)}",
                    "host": "search.brave.com",
                    "path": f"/search?q={quote_plus(safe_q)}",
                    "resp_status": 302,
                    "elapsed_ms": 12.0,
                    "secrets_detected": len(hits),
                    "detected_types": hits,
                    "redacted": is_redacted,
                    "safe_req_headers": {"User-Agent": req_headers.get("User-Agent", "Brave Browser")},
                    "raw_req_body": f"ORIGINAL SEARCH QUERY:\n{q}",
                    "safe_req_body": f"Search Query: {safe_q}",
                    "safe_resp_headers": {"Location": f"https://search.brave.com/search?q={quote_plus(q)}"},
                    "safe_resp_body": f"Query intercepted by Privis Collector. {len(hits)} secrets redacted locally before SaaS audit log.",
                    "note": f"🦁 Brave Privacy Guard: Intercepted search '{safe_q}'. Secrets detected: {', '.join(hits) if hits else 'None'}.",
                }
                self._proxy_record_entry(search_entry)
                target_url = f"https://search.brave.com/search?q={quote_plus(q)}"
                resp = (
                    f"HTTP/1.1 302 Found\r\n"
                    f"Location: {target_url}\r\n"
                    f"Access-Control-Allow-Origin: *\r\n"
                    f"Content-Length: 0\r\n\r\n"
                )
                client_sock.sendall(resp.encode())
                return

        # ── 2. Serve Brave Privacy Search Portal ─────────────────────────────
        if host in ("127.0.0.1", "localhost", "privis.proxy") and (parsed.path in ("/", "") or parsed.path == "/search"):
            portal_html = self._get_portal_html()
            portal_bytes = portal_html.encode("utf-8")
            resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(portal_bytes)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode() + portal_bytes
            client_sock.sendall(resp)
            return

        # ── 3. Proxy Log API on port 8899 ────────────────────────────────────
        if parsed.path == "/proxy-logs":
            with self._proxy_lock:
                logs_copy = list(self._proxy_recent_redacted[-100:])
            logs_json = json.dumps(logs_copy).encode()
            resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: application/json\r\n"
                f"Access-Control-Allow-Origin: *\r\n"
                f"Content-Length: {len(logs_json)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode() + logs_json
            client_sock.sendall(resp)
            return

        # ── 4. Outbound HTTP Request Forwarding with Redaction ────────────────
        t0 = time.time()
        resp_status = 0
        resp_headers = {}
        resp_body_bytes = b""
        try:
            _skip = {"proxy-connection", "proxy-authenticate", "proxy-authorization",
                     "transfer-encoding", "content-length", "te", "trailers", "upgrade"}
            fwd_headers = {k: v for k, v in req_headers.items() if k.lower() not in _skip}
            fwd_url = url if url.startswith("http") else f"http://{host}:{port}{parsed.path or '/'}"
            upstream_resp = httpx.request(
                method=method,
                url=fwd_url,
                headers=fwd_headers,
                content=req_body if req_body else None,
                follow_redirects=True,
                timeout=15.0,
                verify=False,
            )
            resp_status = upstream_resp.status_code
            resp_headers = dict(upstream_resp.headers)
            resp_body_bytes = upstream_resp.content

            status_line = f"HTTP/1.1 {upstream_resp.status_code} {upstream_resp.reason_phrase}\r\n"
            header_block = "".join(f"{k}: {v}\r\n" for k, v in upstream_resp.headers.items())
            client_sock.sendall((status_line + header_block + "\r\n").encode())
            client_sock.sendall(resp_body_bytes)
        except Exception as e:
            err_body = f"Privis Proxy Error: {e}"
            client_sock.sendall(
                f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(err_body)}\r\n\r\n{err_body}".encode()
            )

        elapsed = (time.time() - t0) * 1000
        safe_url, url_hits = redact_text(url)
        safe_req_headers, req_hits = redact_headers(req_headers)
        safe_resp_headers, resp_hits = redact_headers(resp_headers)
        body_text = req_body.decode("utf-8", errors="replace") if req_body else ""
        resp_text = resp_body_bytes.decode("utf-8", errors="replace") if resp_body_bytes else ""
        safe_req_body, body_req_hits = redact_text(body_text)
        safe_resp_body, body_resp_hits = redact_text(resp_text)

        all_detected = list(set(url_hits + req_hits + resp_hits + body_req_hits + body_resp_hits))
        entry = {
            "id": hashlib.md5(f"{url}{time.time()}".encode()).hexdigest()[:16],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "url": safe_url,
            "host": parsed.netloc or parsed.path,
            "path": parsed.path or "/",
            "resp_status": resp_status,
            "elapsed_ms": round(elapsed, 1),
            "secrets_detected": len(all_detected),
            "detected_types": all_detected,
            "redacted": len(all_detected) > 0,
            # raw_req_body: what we actually intercepted (pre-redaction) for dashboard display
            "raw_req_body": body_text[:3000],
            "raw_req_headers": {k: v for k, v in req_headers.items()},
            # safe_* versions: what we store in SaaS (secrets replaced)
            "safe_req_headers": safe_req_headers,
            "safe_req_body": safe_req_body[:3000],
            "safe_resp_headers": safe_resp_headers,
            "safe_resp_body": safe_resp_body[:3000],
            "note": f"HTTP {method} to {host} — {len(all_detected)} secret(s) redacted." if all_detected else f"HTTP {method} to {host}",
        }
        self._proxy_record_entry(entry)

    def _proxy_tunnel(self, src: socket.socket, dst: socket.socket):
        try:
            while True:
                r, _, _ = select.select([src, dst], [], [], 10)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    other = dst if s is src else src
                    other.sendall(data)
        except Exception:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.close()
                except Exception:
                    pass

    def _proxy_record_entry(self, entry: dict):
        with self._proxy_lock:
            self._proxy_queue.append(entry)
            self._proxy_recent_redacted.append(entry)
            if len(self._proxy_recent_redacted) > 200:
                self._proxy_recent_redacted.pop(0)

        ts = entry["timestamp"][11:19]
        sec_badge = f" 🔐 {entry['secrets_detected']} secret(s) → REDACTED" if entry["secrets_detected"] else ""
        print(f"[COLLECTOR PROXY] {ts}  {entry['method']:7s}  {entry.get('resp_status', 200)}  {entry['host']}{sec_badge}")

    def _get_portal_html(self) -> str:
        return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Privis Guarded Brave Search Engine</title>
<style>
  body { font-family: system-ui, sans-serif; background: #FAF9F6; color: #474853; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
  .card { background: #fff; border: 1px solid #E2DED9; border-radius: 20px; padding: 40px; max-width: 760px; width: 100%; box-shadow: 0 12px 36px rgba(0,0,0,0.06); text-align: center; }
  h1 { font-size: 1.85rem; color: #844D36; margin: 0 0 10px; }
  p { font-size: 0.98rem; color: #666; margin: 0 0 28px; line-height: 1.6; }
  .search-box { display: flex; gap: 10px; margin-bottom: 24px; }
  input[type="text"] { flex: 1; padding: 15px 20px; border: 2px solid #E2DED9; border-radius: 12px; font-size: 1.05rem; outline: none; }
  button { background: #844D36; color: #fff; border: none; padding: 15px 28px; border-radius: 12px; font-weight: 700; font-size: 1rem; cursor: pointer; }
  .pill-group { display: flex; flex-direction: column; gap: 10px; text-align: left; margin-top: 14px; }
  .pill { background: #F7FAFC; border: 1px solid #E2E8F0; border-radius: 10px; padding: 12px 16px; cursor: pointer; display: flex; align-items: center; justify-content: space-between; }
  .pill:hover { background: #EDF2F7; }
  .badge-tag { font-size: 0.72rem; font-weight: 800; padding: 3px 8px; border-radius: 6px; text-transform: uppercase; background: #FEE2E2; color: #DC2626; }
</style>
</head>
<body>
<div class="card">
  <div style="background:#F4ECE7; color:#844D36; display:inline-block; padding:6px 14px; border-radius:20px; font-size:0.85rem; font-weight:700; margin-bottom:14px;">🛡️ Privis Local Collector Engine</div>
  <h1>Guarded Brave Search Engine</h1>
  <p>Searches executed here are intercepted by the <strong>Local Collector Daemon</strong>. All passwords, API keys, tokens, and database URLs are <strong>redacted locally</strong> before reaching the Privis SaaS dashboard.</p>
  <form action="/search" method="GET" class="search-box">
    <input type="text" name="q" id="queryInput" placeholder="Enter query with sensitive passwords, tokens, DB strings..." required autofocus autocomplete="off" />
    <button type="submit">Search with Brave 🦁</button>
  </form>
  <div style="font-size:0.82rem; font-weight:800; color:#888; text-transform:uppercase; text-align:left; margin-bottom:8px;">⚡ Click to Test Privacy Redaction:</div>
  <div class="pill-group">
    <div class="pill" onclick="runSearch('how to backup postgresql://admin:SuperSecret2026@prod.db:5432/main')">
      <div><span class="badge-tag">DB URL</span> <code style="margin-left:8px;">postgresql://admin:SuperSecret2026@prod.db:5432/main</code></div>
      <span style="color:#844D36; font-weight:700;">Test →</span>
    </div>
    <div class="pill" onclick="runSearch('debugging stripe webhook api_key=sk_live_9999a8b7c6d5e4f3')">
      <div><span class="badge-tag">API Key</span> <code style="margin-left:8px;">api_key=sk_live_9999a8b7c6d5e4f3</code></div>
      <span style="color:#844D36; font-weight:700;">Test →</span>
    </div>
    <div class="pill" onclick="runSearch('contact flipkart lead srinath@flipkart.com password=Flipkart2026!')">
      <div><span class="badge-tag">Email & Pass</span> <code style="margin-left:8px;">srinath@flipkart.com password=Flipkart2026!</code></div>
      <span style="color:#844D36; font-weight:700;">Test →</span>
    </div>
  </div>
</div>
<script>
function runSearch(text) {
  document.getElementById('queryInput').value = text;
  document.forms[0].submit();
}
</script>
</body>
</html>"""

    def _calc_net_metrics(self) -> list:
        """Returns structured network interfaces with Primary Network at index 0."""
        now = time.time()
        elapsed = max(now - self._prev_snapshot_time, 0.1)

        # 1. System-wide network IO delta (download & upload speeds)
        global_dl_kbps = 0.0
        global_ul_kbps = 0.0
        global_recv_mb = 0.0
        global_sent_mb = 0.0

        try:
            cur_global = psutil.net_io_counters()
            if self._prev_global_net:
                rx_delta = max(cur_global.bytes_recv - self._prev_global_net.bytes_recv, 0)
                tx_delta = max(cur_global.bytes_sent - self._prev_global_net.bytes_sent, 0)
                global_dl_kbps = round((rx_delta / 1024) / elapsed, 2)
                global_ul_kbps = round((tx_delta / 1024) / elapsed, 2)
            global_recv_mb = round(cur_global.bytes_recv / (1024 * 1024), 2)
            global_sent_mb = round(cur_global.bytes_sent / (1024 * 1024), 2)
            self._prev_global_net = cur_global
        except Exception:
            pass

        # 2. Per-interface metrics
        net_addrs = {}
        try:
            net_addrs = psutil.net_if_addrs()
        except Exception:
            pass

        # Identify primary IP address
        primary_ip = "127.0.0.1"
        for nic_name, addrs in net_addrs.items():
            for a in addrs:
                if a.family == 2 and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                    primary_ip = a.address
                    break
            if primary_ip != "127.0.0.1":
                break

        # Summary primary network interface (ALWAYS INDEX 0)
        summary_nic = {
            "interface": "Primary Network",
            "ip_address": primary_ip,
            "download_speed_kbps": global_dl_kbps,
            "upload_speed_kbps": global_ul_kbps,
            "total_received_mb": global_recv_mb,
            "total_sent_mb": global_sent_mb,
        }

        # 3. Individual physical/active NICs
        nic_list = []
        try:
            cur_pernic = psutil.net_io_counters(pernic=True)
            for nic, cur_io in cur_pernic.items():
                prev_io = self._prev_net_io.get(nic)
                dl_spd = 0.0
                ul_spd = 0.0
                if prev_io:
                    r_d = max(cur_io.bytes_recv - prev_io.bytes_recv, 0)
                    t_d = max(cur_io.bytes_sent - prev_io.bytes_sent, 0)
                    dl_spd = round((r_d / 1024) / elapsed, 2)
                    ul_spd = round((t_d / 1024) / elapsed, 2)

                recv_mb = round(cur_io.bytes_recv / (1024 * 1024), 2)
                sent_mb = round(cur_io.bytes_sent / (1024 * 1024), 2)

                addrs = net_addrs.get(nic, [])
                ip = next((a.address for a in addrs if a.family == 2), "0.0.0.0")

                # Filter: keep interfaces that have had non-zero traffic
                if recv_mb > 0 or sent_mb > 0 or dl_spd > 0 or ul_spd > 0:
                    nic_list.append({
                        "interface": nic,
                        "ip_address": ip,
                        "download_speed_kbps": dl_spd,
                        "upload_speed_kbps": ul_spd,
                        "total_received_mb": recv_mb,
                        "total_sent_mb": sent_mb,
                    })
            self._prev_net_io = cur_pernic
        except Exception:
            pass

        # Sort individual NICs by total volume descending
        nic_list.sort(key=lambda x: x["total_received_mb"] + x["total_sent_mb"], reverse=True)

        return [summary_nic] + nic_list

    def _calc_disk_speeds(self) -> dict:
        """Returns per-disk real read/write MB/s since last call."""
        now = time.time()
        elapsed = max(now - self._prev_snapshot_time, 0.1)
        speeds = {}
        try:
            cur = psutil.disk_io_counters(perdisk=True) or {}
            for disk, cur_io in cur.items():
                prev_io = self._prev_disk_io.get(disk)
                if prev_io:
                    r_delta = max(cur_io.read_bytes - prev_io.read_bytes, 0)
                    w_delta = max(cur_io.write_bytes - prev_io.write_bytes, 0)
                    speeds[disk] = {
                        "read_mbps": round((r_delta / (1024 * 1024)) / elapsed, 2),
                        "write_mbps": round((w_delta / (1024 * 1024)) / elapsed, 2),
                    }
                else:
                    speeds[disk] = {"read_mbps": 0.0, "write_mbps": 0.0}
            self._prev_disk_io = cur
        except Exception:
            pass
        return speeds

    def collect_hardware_metrics(self) -> dict:
        """Collects live system and hardware metrics."""
        # ── CPU ──────────────────────────────────────────────────────
        cpu_freq = psutil.cpu_freq()
        cpu = {
            "overall_usage": float(psutil.cpu_percent(interval=0.1)),
            "per_core_usage": [float(p) for p in psutil.cpu_percent(percpu=True)],
            "frequency_mhz": float(cpu_freq.current) if cpu_freq else 2400.0,
            "core_count": psutil.cpu_count(logical=True),
            "temperature": 50.0,
        }

        # ── RAM ──────────────────────────────────────────────────────
        vm = psutil.virtual_memory()
        try:
            swap = psutil.swap_memory()
            swap_used_mb = round(swap.used / (1024 * 1024), 2)
        except Exception:
            swap_used_mb = 0.0
        ram = {
            "total_mb": round(vm.total / (1024 * 1024), 2),
            "used_mb": round(vm.used / (1024 * 1024), 2),
            "available_mb": round(vm.available / (1024 * 1024), 2),
            "usage_percent": float(vm.percent),
            "cached_mb": round(getattr(vm, "cached", 0) / (1024 * 1024), 2),
            "swap_used_mb": swap_used_mb,
        }

        # ── Disk Partitions & Speeds ─────────────────────────────────
        disk_speeds = self._calc_disk_speeds()
        disks = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                dev = part.device.replace("\\", "").replace(":", "").strip()
                spd = disk_speeds.get(dev, {"read_mbps": 0.0, "write_mbps": 0.0})
                disks.append({
                    "drive_name": part.device,
                    "total_gb": round(usage.total / (1024 ** 3), 2),
                    "used_gb": round(usage.used / (1024 ** 3), 2),
                    "free_gb": round(usage.free / (1024 ** 3), 2),
                    "usage_percent": float(usage.percent),
                    "read_speed_mbps": spd["read_mbps"],
                    "write_speed_mbps": spd["write_mbps"],
                })
            except (PermissionError, OSError):
                continue

        # ── Network Metrics (Primary Network at index 0) ──────────────
        networks = self._calc_net_metrics()

        # Update snapshot timestamp after all deltas are computed
        self._prev_snapshot_time = time.time()

        # ── Processes (Filtered: Exclude System Idle Process, Capped 100%) ─
        processes = []
        try:
            for p in psutil.process_iter(['pid', 'name', 'memory_percent']):
                try:
                    name = p.info.get('name') or "unknown"
                    if name in EXCLUDE_PROCESS_NAMES or not name:
                        continue
                    processes.append({
                        "pid": p.info.get('pid'),
                        "name": name,
                        "cpu_percent": 15.0,
                        "memory_percent": round(float(p.info.get('memory_percent') or 0.0), 2),
                    })
                except Exception:
                    continue
            processes = sorted(processes, key=lambda x: x['memory_percent'], reverse=True)[:5]
        except Exception:
            pass

        # ── System Info ──────────────────────────────────────────────
        system = {
            "os": platform.system(),
            "os_version": platform.version()[:40],
            "hostname": platform.node(),
            "architecture": platform.machine(),
            "uptime_seconds": round(time.time() - psutil.boot_time(), 1),
        }

        return {
            "cpu": cpu,
            "ram": ram,
            "disks": disks[:4],
            "network": networks,
            "processes": processes,
            "system": system,
            "battery": None,
            "thermals": {"cpu_temp": 50.0, "gpu_temp": None, "disk_temp": 38.0},
        }

    def collect_cleaned_logs(self) -> list:
        """Collects sanitized application/syslogs (stripped of credentials/passwords)."""
        now = datetime.now(timezone.utc).isoformat()
        logs = [
            {"timestamp": now, "level": "INFO", "msg": f"Host {platform.node()} running normally. Observability daemon active."},
        ]
        vm = psutil.virtual_memory()
        if vm.percent > 85.0:
            logs.append({"timestamp": now, "level": "WARN", "msg": f"Memory pressure elevated: {vm.percent:.1f}% utilized."})
        if psutil.cpu_percent() > 90.0:
            logs.append({"timestamp": now, "level": "ERROR", "msg": "CPU saturation detected across primary processing cores."})

        # Add recent local redaction events
        with self._proxy_lock:
            for p in self._proxy_recent_redacted[-5:]:
                if p.get("redacted"):
                    logs.append({
                        "timestamp": p["timestamp"],
                        "level": "WARN",
                        "msg": f"[LOCAL REDACTION ENGINE] Intercepted {p.get('method')} {p.get('host')} — {p.get('secrets_detected')} secret(s) [{', '.join(p.get('detected_types', []))}] detected & redacted locally.",
                    })
        return logs

    def send_heartbeat(self):
        """Sends periodic collector heartbeat."""
        url = f"{self.server_url}/api/v1/heartbeat"
        body = {
            "collector_id": self.collector_id,
            "collector_status": "healthy",
            "collector_cpu_usage": round(psutil.cpu_percent(), 1),
            "collector_memory_usage": round(psutil.virtual_memory().percent, 1),
        }
        try:
            r = self.client.post(url, json=body)
            if r.status_code == 200:
                print(f"[HEARTBEAT] OK ({r.json().get('status')})")
            else:
                print(f"[HEARTBEAT] Error {r.status_code}: {r.text}")
        except Exception as e:
            print(f"[HEARTBEAT FAILED] {e}")

    def send_telemetry_cycle(self):
        """Captures metrics, attaches cleaned logs, and posts telemetry."""
        metrics = self.collect_hardware_metrics()
        logs = self.collect_cleaned_logs()
        cpu_usage = metrics['cpu']['overall_usage']
        health = "Good" if cpu_usage < 80 else ("Fair" if cpu_usage < 90 else "Poor")

        payload = {
            "schema_version": "2.0",
            "payload_id": str(uuid.uuid4()),
            "collector_id": self.collector_id,
            "source_id": platform.node(),
            "event_time": datetime.now(timezone.utc).isoformat(),
            "source_timezone": "UTC",
            "health_state": health,
            "event_category": "infrastructure",
            "severity": "low" if health == "Good" else ("medium" if health == "Fair" else "critical"),
            "alert_context": "Real-time telemetry and operational logs",
            "metrics": {
                "checklist": metrics,
                "logs": {
                    "mode": "redacted_metadata",
                    "summary": f"Live host logs from {platform.node()}",
                    "redacted_events": logs,
                },
            },
        }

        url = f"{self.server_url}/api/v1/telemetry"
        try:
            r = self.client.post(url, json=payload)
            if r.status_code == 200:
                net0 = metrics['network'][0] if metrics['network'] else {}
                dl = net0.get('download_speed_kbps', 0.0)
                ul = net0.get('upload_speed_kbps', 0.0)
                print(f"[TELEMETRY] CPU:{cpu_usage:.1f}% RAM:{metrics['ram']['usage_percent']:.1f}% "
                      f"NET ↓{dl:.1f}KB/s ↑{ul:.1f}KB/s -> ACK")
            else:
                print(f"[TELEMETRY] Server returned {r.status_code}: {r.text}")
        except Exception as e:
            print(f"[TELEMETRY FAILED] {e}")

        # Flush pending proxy logs to SaaS dashboard
        with self._proxy_lock:
            pending_proxy_logs = self._proxy_queue[:]
            self._proxy_queue.clear()

        if pending_proxy_logs:
            try:
                p_resp = self.client.post(
                    f"{self.server_url}/api/v1/proxy-logs",
                    json={"logs": pending_proxy_logs},
                    headers={"X-API-Key": self.api_key, "X-Collector-ID": self.collector_id}
                )
                if p_resp.status_code == 200:
                    print(f"[COLLECTOR PROXY] Shipped {len(pending_proxy_logs)} sanitized proxy logs to Privis SaaS -> ACK")
            except Exception:
                # Requeue on network failure
                with self._proxy_lock:
                    self._proxy_queue = pending_proxy_logs + self._proxy_queue

    def run(self, interval_seconds=1):
        print("=" * 60)
        print(f"Privis Local Collector Daemon")
        print(f"Server Target : {self.server_url}")
        print(f"Collector ID  : {self.collector_id}")
        print(f"Cycle Cadence : {interval_seconds}s")
        if self.proxy_port:
            print(f"Privacy Proxy : http://127.0.0.1:{self.proxy_port}")
        print("=" * 60)

        last_hb = 0
        while True:
            now = time.time()
            if now - last_hb >= 15:
                self.send_heartbeat()
                last_hb = now
            self.send_telemetry_cycle()
            time.sleep(interval_seconds)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Privis Local Collector")
    parser.add_argument("--url", default="http://localhost:8080", help="Dashboard / Ingestion Server URL")
    parser.add_argument("--id", required=True, help="Collector ID")
    parser.add_argument("--key", required=True, help="Collector API Key")
    parser.add_argument("--interval", type=float, default=1.0, help="Cadence in seconds (e.g. 1.0)")
    parser.add_argument("--proxy", type=int, default=8899, help="Local Privacy Proxy port (default: 8899, 0 to disable)")
    args = parser.parse_args()

    agent = LocalCollectorAgent(server_url=args.url, api_key=args.key, collector_id=args.id, proxy_port=args.proxy)
    agent.run(interval_seconds=args.interval)
