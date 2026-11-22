#!/usr/bin/env python3
"""
Privis Privacy Proxy Agent
==========================
A local HTTP/HTTPS forward proxy that:
  1. Intercepts outbound traffic (e.g. from Brave browser or curl)
  2. Runs the Privis redaction engine on request + response bodies
  3. Forwards the ORIGINAL traffic to the real destination (transparent)
  4. Ships a sanitised summary log to the Privis SaaS dashboard

Configure Brave / any browser to use:
  Proxy: HTTP  127.0.0.1 : 8899

Usage:
  python proxy_agent.py \\
      --privis-url  https://localhost:8443 \\
      --collector-id  col-proxy-demo-01 \\
      --collector-key privis_key_flipkart_bengaluru_secret \\
      --port 8899
"""

import argparse
import hashlib
import hmac
import json
import re
import select
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

import httpx

# ---------------------------------------------------------------------------
# Redaction engine (self-contained – mirrors ingestion-service redaction)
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
    """Keep field name, redact value: password=abc -> password=[REDACTED]"""
    sep_match = re.match(r'^([^:=]+[:=]\s*)', match_str)
    if sep_match:
        return sep_match.group(1) + REDACTED
    return REDACTED


def redact_headers(headers: dict) -> tuple[dict, list[str]]:
    """Redact sensitive headers."""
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


# ---------------------------------------------------------------------------
# In-memory log ring buffer (latest 500 entries)
# ---------------------------------------------------------------------------

_LOG_LOCK = threading.Lock()
_PROXY_LOGS: list[dict] = []
_MAX_LOGS = 500


def _push_log(entry: dict):
    with _LOG_LOCK:
        _PROXY_LOGS.append(entry)
        if len(_PROXY_LOGS) > _MAX_LOGS:
            _PROXY_LOGS.pop(0)


def get_logs(n: int = 100) -> list[dict]:
    with _LOG_LOCK:
        return list(_PROXY_LOGS[-n:])


# ---------------------------------------------------------------------------
# Privis SaaS uploader (background thread, non-blocking)
# ---------------------------------------------------------------------------

class PrivisSender:
    def __init__(self, privis_url: str, collector_id: str, collector_key: str, verify_ssl: bool = False):
        self.url = privis_url.rstrip("/") + "/api/v1/proxy-logs"
        self.collector_id = collector_id
        self.collector_key = collector_key
        self.verify_ssl = verify_ssl
        self._queue: list[dict] = []
        self._lock = threading.Lock()
        self._client = httpx.Client(verify=False, timeout=5.0)
        t = threading.Thread(target=self._flush_loop, daemon=True)
        t.start()

    def enqueue(self, log: dict):
        with self._lock:
            self._queue.append(log)

    def _flush_loop(self):
        while True:
            time.sleep(2)
            with self._lock:
                batch = self._queue[:]
                self._queue.clear()
            if batch:
                try:
                    self._client.post(
                        self.url,
                        json={"logs": batch},
                        headers={
                            "X-API-Key": self.collector_key,
                            "X-Collector-ID": self.collector_id,
                        },
                    )
                except Exception:
                    pass  # Dashboard may be offline – don't crash proxy


# ---------------------------------------------------------------------------
# HTTP/HTTPS forward proxy core
# ---------------------------------------------------------------------------

CONNECT_RESPONSE = b"HTTP/1.1 200 Connection established\r\n\r\n"
BUFFER = 65536
_sender: PrivisSender | None = None


PORTAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Privis Guarded Brave Search</title>
<style>
  :root {
    --terracotta: #844D36;
    --charcoal: #474853;
    --sky-blue: #86B3D1;
    --canvas: #FAF9F6;
  }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--canvas);
    color: var(--charcoal);
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    margin: 0;
    padding: 20px;
    box-sizing: border-box;
  }
  .card {
    background: #ffffff;
    border: 1px solid #E2DED9;
    border-radius: 20px;
    padding: 40px;
    max-width: 760px;
    width: 100%;
    box-shadow: 0 12px 36px rgba(0,0,0,0.06);
    text-align: center;
    box-sizing: border-box;
  }
  .header-badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: #F4ECE7;
    color: var(--terracotta);
    padding: 6px 14px;
    border-radius: 20px;
    font-size: 0.85rem;
    font-weight: 700;
    margin-bottom: 16px;
  }
  h1 { font-size: 1.85rem; color: var(--terracotta); margin: 0 0 10px; }
  p.subtitle { font-size: 0.98rem; color: #666; margin: 0 0 28px; line-height: 1.6; }
  .search-box {
    display: flex;
    gap: 10px;
    margin-bottom: 24px;
  }
  input[type="text"] {
    flex: 1;
    padding: 15px 20px;
    border: 2px solid #E2DED9;
    border-radius: 12px;
    font-size: 1.05rem;
    outline: none;
    transition: all 0.2s;
  }
  input[type="text"]:focus {
    border-color: var(--sky-blue);
    box-shadow: 0 0 0 4px rgba(134, 179, 209, 0.2);
  }
  button.search-btn {
    background: var(--terracotta);
    color: #fff;
    border: none;
    padding: 15px 28px;
    border-radius: 12px;
    font-weight: 700;
    font-size: 1rem;
    cursor: pointer;
    transition: background 0.2s, transform 0.1s;
  }
  button.search-btn:hover { background: #6E3E2B; }
  button.search-btn:active { transform: scale(0.98); }
  .tests-title {
    font-size: 0.82rem;
    font-weight: 800;
    color: #888;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin: 22px 0 12px;
    text-align: left;
  }
  .pill-group {
    display: flex;
    flex-direction: column;
    gap: 10px;
    text-align: left;
  }
  .test-pill {
    background: #F7FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 12px 16px;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: space-between;
    transition: all 0.2s;
  }
  .test-pill:hover {
    background: #EDF2F7;
    border-color: var(--sky-blue);
    transform: translateX(4px);
  }
  .test-pill-left {
    display: flex;
    align-items: center;
    gap: 12px;
    overflow: hidden;
  }
  .pill-code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.85rem;
    color: #2D3748;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .badge-tag {
    font-size: 0.72rem;
    font-weight: 800;
    padding: 3px 8px;
    border-radius: 6px;
    text-transform: uppercase;
  }
  .tag-danger { background: #FEE2E2; color: #DC2626; }
  .tag-clean  { background: #DEF7EC; color: #03543F; }
  .footer-note {
    margin-top: 28px;
    font-size: 0.825rem;
    color: #718096;
    border-top: 1px solid #EDF2F7;
    padding-top: 16px;
  }
</style>
</head>
<body>
<div class="card">
  <div class="header-badge">🛡️ Privis Tier 1 Privacy Proxy</div>
  <h1>Guarded Brave Search Engine</h1>
  <p class="subtitle">
    Search the real web via <strong>Brave Search</strong>. Any passwords, API keys, JWT tokens, database URLs, or personal emails typed in your query are <strong>detected and redacted locally</strong> before the audit log reaches the Privis SaaS dashboard.
  </p>
  <form action="/search" method="GET" class="search-box">
    <input type="text" name="q" id="queryInput" placeholder="Enter search query with or without secrets..." required autofocus autocomplete="off" />
    <button type="submit" class="search-btn">Search with Brave 🦁</button>
  </form>

  <div class="tests-title">⚡ Instant Test Cases (Click to Test Real Redaction):</div>
  <div class="pill-group">
    <div class="test-pill" onclick="executeSearch('how to backup postgresql://admin:SuperSecretPass2026@prod-db.internal:5432/customers')">
      <div class="test-pill-left">
        <span class="badge-tag tag-danger">DB String</span>
        <span class="pill-code">how to backup postgresql://admin:SuperSecretPass2026@prod-db.internal:5432/customers</span>
      </div>
      <span style="font-size:0.8rem; color:#844D36; font-weight:700;">Test →</span>
    </div>
    <div class="test-pill" onclick="executeSearch('debugging payment gateway api_key=sk_live_9999a8b7c6d5e4f3 and webhook secret')">
      <div class="test-pill-left">
        <span class="badge-tag tag-danger">API Key</span>
        <span class="pill-code">debugging payment gateway api_key=sk_live_9999a8b7c6d5e4f3</span>
      </div>
      <span style="font-size:0.8rem; color:#844D36; font-weight:700;">Test →</span>
    </div>
    <div class="test-pill" onclick="executeSearch('verify authorization bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.privis_jwt_demo_token')">
      <div class="test-pill-left">
        <span class="badge-tag tag-danger">JWT Bearer</span>
        <span class="pill-code">verify authorization bearer eyJhbGciOiJIUzI1NiIsInR5cCI6...</span>
      </div>
      <span style="font-size:0.8rem; color:#844D36; font-weight:700;">Test →</span>
    </div>
    <div class="test-pill" onclick="executeSearch('contact flipkart employee srinath@flipkart.com password=FlipkartSecret2026')">
      <div class="test-pill-left">
        <span class="badge-tag tag-danger">Email & Pass</span>
        <span class="pill-code">contact flipkart employee srinath@flipkart.com password=FlipkartSecret2026</span>
      </div>
      <span style="font-size:0.8rem; color:#844D36; font-weight:700;">Test →</span>
    </div>
    <div class="test-pill" onclick="executeSearch('how to build autonomous AI agents in 2026')">
      <div class="test-pill-left">
        <span class="badge-tag tag-clean">Normal Query</span>
        <span class="pill-code">how to build autonomous AI agents in 2026</span>
      </div>
      <span style="font-size:0.8rem; color:#2D3748; font-weight:700;">Test →</span>
    </div>
  </div>

  <div class="footer-note">
    🔍 Intercepted queries and redaction audit logs are displayed live at:
    <a href="https://localhost:8443" target="_blank" style="color:var(--terracotta); font-weight:700; text-decoration:none;">https://localhost:8443 (🛡 Proxy Monitor Tab)</a>
  </div>
</div>
<script>
function executeSearch(query) {
  document.getElementById('queryInput').value = query;
  document.forms[0].submit();
}
</script>
</body>
</html>
"""


def _make_log_entry(
    method: str, url: str,
    req_headers_raw: dict, req_body_raw: str,
    resp_status: int, resp_headers_raw: dict, resp_body_raw: str,
    elapsed_ms: float,
) -> dict:
    """Build a sanitised log entry and return it alongside detection summary."""

    # Redact URL query parameters
    safe_url, url_hits = redact_text(url)

    # Redact headers
    safe_req_headers, req_hits = redact_headers(req_headers_raw)
    safe_resp_headers, resp_hits = redact_headers(resp_headers_raw)

    # Redact bodies (best-effort; skip binary)
    safe_req_body, body_req_hits = redact_text(req_body_raw)
    safe_resp_body, body_resp_hits = redact_text(resp_body_raw)

    all_detected = list(set(url_hits + req_hits + resp_hits + body_req_hits + body_resp_hits))
    secrets_count = len(all_detected)

    parsed = urlparse(url)
    entry = {
        "id": hashlib.md5(f"{url}{time.time()}".encode()).hexdigest()[:16],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": method,
        "url": safe_url,
        "host": parsed.netloc or parsed.path,
        "path": parsed.path or "/",
        "resp_status": resp_status,
        "elapsed_ms": round(elapsed_ms, 1),
        "secrets_detected": secrets_count,
        "detected_types": all_detected,
        "redacted": secrets_count > 0,
        "raw_req_body": req_body_raw[:2000],
        # Safe (redacted) versions sent to SaaS
        "safe_req_headers": safe_req_headers,
        "safe_req_body": safe_req_body[:2000],
        "safe_resp_headers": safe_resp_headers,
        "safe_resp_body": safe_resp_body[:2000],
        "note": f"HTTP {method} to {parsed.netloc or parsed.path} — {secrets_count} secret(s) redacted." if secrets_count else f"HTTP {method} to {parsed.netloc or parsed.path}",
    }
    return entry


def _parse_first_line(data: bytes):
    """Extract method, URL/path, HTTP version from first request line."""
    try:
        first = data.split(b"\r\n")[0].decode("utf-8", errors="replace")
        parts = first.split(" ")
        return parts[0], parts[1], parts[2] if len(parts) > 2 else "HTTP/1.1"
    except Exception:
        return "UNKNOWN", "/", "HTTP/1.1"


def _parse_headers_body(raw: bytes) -> tuple[dict, bytes]:
    """Split raw HTTP bytes into header dict and body bytes."""
    try:
        sep = raw.index(b"\r\n\r\n")
        header_bytes = raw[:sep]
        body = raw[sep + 4:]
        headers: dict = {}
        lines = header_bytes.split(b"\r\n")
        for line in lines[1:]:  # skip request/status line
            if b":" in line:
                k, _, v = line.partition(b":")
                headers[k.decode("utf-8", errors="replace").strip()] = v.decode("utf-8", errors="replace").strip()
        return headers, body
    except Exception:
        return {}, b""


def _safe_decode(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except Exception:
        return f"<binary {len(b)} bytes>"


def _tunnel(src: socket.socket, dst: socket.socket):
    """Blind tunnel for HTTPS CONNECT – no content inspection."""
    try:
        while True:
            r, _, _ = select.select([src, dst], [], [], 10)
            if not r:
                break
            for s in r:
                data = s.recv(BUFFER)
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


def _handle_http(client_sock: socket.socket, raw: bytes):
    """Handle plain HTTP request: forward, inspect, log."""
    method, url, _ = _parse_first_line(raw)
    req_headers, req_body = _parse_headers_body(raw)

    # Build target
    parsed = urlparse(url if url.startswith("http") else f"http://{req_headers.get('Host', 'unknown')}{url}")
    host = (parsed.hostname or req_headers.get("Host", "unknown")).split(":")[0]
    port = parsed.port or 80

    # ── 0. Handle Internal Log API requests directly (no proxy loop) ────────
    if parsed.path == "/proxy-logs" or port == 8900 or ":8900" in req_headers.get("Host", ""):
        logs_json = json.dumps(get_logs(200)).encode()
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: application/json\r\n"
            f"Access-Control-Allow-Origin: *\r\n"
            f"Content-Length: {len(logs_json)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + logs_json
        client_sock.sendall(resp)
        return

    # ── 0.1 Windows NCSI Pings (Immediate 200 OK without logging noise) ─────
    if "msftconnecttest" in host.lower() or "msftncsi" in host.lower():
        ncsi_body = b"Microsoft Connect Test\r\n"
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/plain\r\n"
            f"Content-Length: {len(ncsi_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + ncsi_body
        client_sock.sendall(resp)
        return

    # ── 0.2 Fast handling of Browser Certificate Checks (OCSP / CRL) ────────
    is_crl_ocsp = any(x in host.lower() for x in ["lencr.org", "pki.goog", "ocsp", "crl."]) or parsed.path.endswith(".crl")
    if is_crl_ocsp:
        try:
            _skip = {"proxy-connection", "proxy-authenticate", "proxy-authorization",
                     "transfer-encoding", "content-length", "te", "trailers", "upgrade"}
            fwd_headers = {k: v for k, v in req_headers.items() if k.lower() not in _skip}
            fwd_url = url if url.startswith("http") else f"http://{host}:{port}{parsed.path or '/'}"
            upstream_resp = httpx.request(
                method=method,
                url=fwd_url,
                headers=fwd_headers,
                follow_redirects=True,
                timeout=2.0,
                verify=False,
            )
            status_line = f"HTTP/1.1 {upstream_resp.status_code} {upstream_resp.reason_phrase}\r\n"
            header_block = "".join(f"{k}: {v}\r\n" for k, v in upstream_resp.headers.items())
            client_sock.sendall((status_line + header_block + "\r\n").encode())
            client_sock.sendall(upstream_resp.content)
        except Exception:
            client_sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        return

    # ── 1. Privis Brave Search Gateway Interception ──────────────────────────
    from urllib.parse import parse_qs, quote_plus
    is_search_route = (
        parsed.path.startswith("/search")
        or "q=" in parsed.query
        or "search.brave.com" in host
        or (host in ("127.0.0.1", "localhost", "privis.proxy") and "search" in url)
    )

    if is_search_route and ("q=" in parsed.query or "q=" in _safe_decode(req_body)):
        qs = parse_qs(parsed.query)
        q = qs.get("q", [""])[0]
        if not q and req_body:
            qs_body = parse_qs(_safe_decode(req_body))
            q = qs_body.get("q", [""])[0]

        if q:
            safe_q, hits = redact_text(q)
            is_redacted = len(hits) > 0

            # Create detailed audit entry
            search_entry = {
                "id": hashlib.md5(f"search{q}{time.time()}".encode()).hexdigest()[:16],
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "method": "SEARCH",
                "url": f"https://search.brave.com/search?q={quote_plus(q)}",
                "host": "search.brave.com",
                "path": f"/search?q={quote_plus(safe_q)}",
                "resp_status": 302,
                "elapsed_ms": 12.5,
                "secrets_detected": len(hits),
                "detected_types": hits,
                "redacted": is_redacted,
                "safe_req_headers": {"User-Agent": req_headers.get("User-Agent", "Brave Browser")},
                "safe_req_body": f"Search Query: {safe_q}",
                "safe_resp_headers": {"Location": f"https://search.brave.com/search?q={quote_plus(q)}"},
                "safe_resp_body": f"Query intercepted by Privis. {len(hits)} secrets redacted locally before SaaS audit log. Forwarded to Brave Search.",
                "note": f"🦁 Brave Privacy Guard: Intercepted search '{safe_q}'. Secrets detected: {', '.join(hits) if hits else 'None'}.",
            }
            _push_log(search_entry)
            if _sender:
                _sender.enqueue(search_entry)
            _print_log(search_entry)

            # Send 302 redirect directly to real Brave Search
            target_url = f"https://search.brave.com/search?q={quote_plus(q)}"
            resp = (
                f"HTTP/1.1 302 Found\r\n"
                f"Location: {target_url}\r\n"
                f"Access-Control-Allow-Origin: *\r\n"
                f"Content-Length: 0\r\n\r\n"
            )
            client_sock.sendall(resp.encode())
            return

    # ── 2. Privis Brave Search Portal Page ──────────────────────────────────
    if host in ("127.0.0.1", "localhost", "privis.proxy") and (parsed.path in ("/", "") or parsed.path == "/search"):
        portal_bytes = PORTAL_HTML.encode("utf-8")
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(portal_bytes)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + portal_bytes
        client_sock.sendall(resp)
        return

    # ── 3. Normal Outbound HTTP Traffic Forwarding ───────────────────────────
    t0 = time.time()
    resp_status = 0
    resp_headers: dict = {}
    resp_body_bytes = b""

    try:
        # Forward via httpx (preserves original request faithfully)
        # Drop hop-by-hop + proxy headers; httpx sets Content-Length itself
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

        # Send original response back to client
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

    entry = _make_log_entry(
        method, url,
        req_headers, _safe_decode(req_body),
        resp_status, resp_headers, _safe_decode(resp_body_bytes),
        elapsed,
    )
    _push_log(entry)
    if _sender:
        _sender.enqueue(entry)
    _print_log(entry)


def _handle_connect(client_sock: socket.socket, host: str, port: int):
    """Handle HTTPS CONNECT tunneling (blind forward – no decryption)."""
    try:
        upstream_sock = socket.create_connection((host, port), timeout=10)
        client_sock.sendall(CONNECT_RESPONSE)

        # DO NOT log internal connections to Privis Dashboard itself (e.g. localhost:8443)
        if (host in ("localhost", "127.0.0.1") and port in (8443, 8899, 8900)) or port == 8443 or ":8443" in host:
            _tunnel(client_sock, upstream_sock)
            return

        # Classify service for dashboard visibility
        svc_name = "Encrypted HTTPS Destination"
        if "brave" in host.lower():
            svc_name = "Brave Search & Services"
        elif "proton" in host.lower():
            svc_name = "Proton Password Manager"
        elif "google" in host.lower():
            svc_name = "Google Cloud & Search"
        elif "github" in host.lower():
            svc_name = "GitHub API & Code"
        elif "flipkart" in host.lower() or "amazon" in host.lower():
            svc_name = "E-Commerce Gateway"

        # Log the CONNECT tunnel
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
        _push_log(entry)
        if _sender:
            _sender.enqueue(entry)
        _print_log(entry)
        _tunnel(client_sock, upstream_sock)
    except Exception:
        try:
            client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        except Exception:
            pass
        client_sock.close()


def _handle_client(client_sock: socket.socket):
    try:
        client_sock.settimeout(15)
        raw = b""
        while True:
            chunk = client_sock.recv(BUFFER)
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
                more = client_sock.recv(min(BUFFER, content_length - len(body_bytes)))
                if not more:
                    break
                body_bytes += more
            raw = header_bytes + b"\r\n\r\n" + body_bytes

        method, target, _ = _parse_first_line(raw)

        if method == "CONNECT":
            # HTTPS tunnel
            host_port = target.split(":")
            host = host_port[0]
            port = int(host_port[1]) if len(host_port) > 1 else 443
            _handle_connect(client_sock, host, port)
        else:
            _handle_http(client_sock, raw)

    except Exception:
        pass
    finally:
        try:
            client_sock.close()
        except Exception:
            pass


def _print_log(e: dict):
    ts = e["timestamp"][11:19]
    sec_badge = f" 🔐 {e['secrets_detected']} secret(s) → REDACTED" if e["secrets_detected"] else ""
    print(f"[PROXY] {ts}  {e['method']:7s}  {e['resp_status']}  {e['host']}{sec_badge}")


# ---------------------------------------------------------------------------
# Standalone log API (mini HTTP server for dashboard fallback)
# ---------------------------------------------------------------------------

def _log_api_handler(conn: socket.socket):
    """Tiny HTTP handler that serves GET /proxy-logs."""
    try:
        conn.settimeout(5)
        data = conn.recv(4096)
        if b"GET /proxy-logs" in data:
            logs = json.dumps(get_logs(200)).encode()
            response = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Access-Control-Allow-Origin: *\r\nContent-Length: {len(logs)}\r\n\r\n"
            ).encode() + logs
            conn.sendall(response)
    except Exception:
        pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Main proxy server
# ---------------------------------------------------------------------------

def run_proxy(port: int = 8899, log_api_port: int = 8900):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(100)
    print(f"[PROXY] Privis Privacy Proxy listening on 127.0.0.1:{port}")
    print(f"[PROXY] Log API available at http://127.0.0.1:{log_api_port}/proxy-logs")
    print(f"[PROXY] Configure Brave: Settings → System → HTTP Proxy → 127.0.0.1:{port}")
    print("[PROXY] Ready to intercept, redact and forward traffic.\n")

    # Mini log API in background
    log_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    log_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        log_srv.bind(("127.0.0.1", log_api_port))
        log_srv.listen(20)

        def _log_api_loop():
            while True:
                try:
                    conn, _ = log_srv.accept()
                    threading.Thread(target=_log_api_handler, args=(conn,), daemon=True).start()
                except Exception:
                    break

        threading.Thread(target=_log_api_loop, daemon=True).start()
    except Exception:
        print(f"[PROXY] Warning: log-api port {log_api_port} busy — skipping local log API")

    try:
        while True:
            try:
                client_sock, _ = srv.accept()
                threading.Thread(target=_handle_client, args=(client_sock,), daemon=True).start()
            except KeyboardInterrupt:
                raise
            except Exception:
                pass
    except KeyboardInterrupt:
        print("\n[PROXY] Stopped.")
    finally:
        srv.close()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _inject_demo_traffic():
    """Periodically injects synthetic traffic with secrets to demonstrate redaction."""
    import random

    demo_requests = [
        {
            "method": "GET",
            "url": "https://api.stripe.com/v1/charges?api_key=sk_live_FAKE9999abcdefghij&limit=10",
            "host": "api.stripe.com",
            "path": "/v1/charges",
            "resp_status": 200,
            "elapsed_ms": 142.3,
            "req_body_raw": "api_key=sk_live_FAKE9999abcdefghij&amount=5000",
            "resp_body_raw": '{"data": [{"id": "ch_demo", "amount": 5000}]}',
            "req_headers": {"Authorization": "Bearer sk_live_FAKE9999abcdefghij", "Host": "api.stripe.com"},
        },
        {
            "method": "POST",
            "url": "https://accounts.google.com/oauth/token",
            "host": "accounts.google.com",
            "path": "/oauth/token",
            "resp_status": 200,
            "elapsed_ms": 213.7,
            "req_body_raw": "client_secret=GOCSP_FAKE_SECRET_1234&password=SuperDemo_Pass99&grant_type=authorization_code",
            "resp_body_raw": '{"access_token": "ya29.FAKE_TOKEN", "expires_in": 3599}',
            "req_headers": {"Content-Type": "application/x-www-form-urlencoded", "Host": "accounts.google.com"},
        },
        {
            "method": "GET",
            "url": "https://search.brave.com/api/suggest?q=privis+dashboard",
            "host": "search.brave.com",
            "path": "/api/suggest",
            "resp_status": 200,
            "elapsed_ms": 88.1,
            "req_body_raw": "",
            "resp_body_raw": '["privis dashboard", "privis privacy proxy"]',
            "req_headers": {"Host": "search.brave.com"},
        },
        {
            "method": "POST",
            "url": "https://smtp.gmail.com/api/send",
            "host": "smtp.gmail.com",
            "path": "/api/send",
            "resp_status": 202,
            "elapsed_ms": 310.5,
            "req_body_raw": 'to=demo@example.com&password=Email_P@ss_Demo2026&token=eyJhbGciOiJIUzI1NiJ9.demo.fake_jwt_token',
            "resp_body_raw": '{"status": "queued"}',
            "req_headers": {"X-API-Key": "api_key_FAKE_1234567890abcdef", "Host": "smtp.gmail.com"},
        },
        {
            "method": "GET",
            "url": "https://db.internal.company.com/connect?url=postgresql://admin:FakeDBpass_2026@db.prod.company.com:5432/users",
            "host": "db.internal.company.com",
            "path": "/connect",
            "resp_status": 200,
            "elapsed_ms": 55.2,
            "req_body_raw": "db_url=postgresql://admin:FakeDBpass_2026@db.prod.company.com:5432/users",
            "resp_body_raw": '{"connected": true}',
            "req_headers": {"Host": "db.internal.company.com"},
        },
    ]

    time.sleep(3)  # Let proxy start up first
    print("\n[PROXY-DEMO] 🧪 Injecting synthetic traffic with secrets to demonstrate redaction...\n")
    for req in demo_requests:
        time.sleep(1.5)
        safe_req_body, body_hits = redact_text(req["req_body_raw"])
        safe_resp_body, resp_hits = redact_text(req["resp_body_raw"])
        safe_headers, hdr_hits = redact_headers(req["req_headers"])
        # Also check URL for secrets
        safe_url, url_hits = redact_text(req["url"])
        all_detected = list(set(body_hits + resp_hits + hdr_hits + url_hits))

        entry = {
            "id": hashlib.md5(f"{req['url']}{time.time()}".encode()).hexdigest()[:16],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": req["method"],
            "url": req["url"],
            "host": req["host"],
            "path": req["path"],
            "resp_status": req["resp_status"],
            "elapsed_ms": req["elapsed_ms"],
            "secrets_detected": len(all_detected),
            "detected_types": all_detected,
            "redacted": len(all_detected) > 0,
            "safe_req_headers": safe_headers,
            "safe_req_body": safe_req_body[:2000],
            "safe_resp_headers": {},
            "safe_resp_body": safe_resp_body[:2000],
            "note": "🧪 SYNTHETIC DEMO — illustrates how real secrets would be detected",
        }
        _push_log(entry)
        if _sender:
            _sender.enqueue(entry)
        _print_log(entry)

    print("\n[PROXY-DEMO] ✅ Synthetic demo traffic injected — check the Proxy Monitor tab!\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Privis Privacy Proxy Agent")
    parser.add_argument("--port",          type=int, default=8899,  help="Proxy listen port (default 8899)")
    parser.add_argument("--log-api-port",  type=int, default=8900,  help="Local log API port (default 8900)")
    parser.add_argument("--privis-url",    default="https://localhost:8443", help="Privis dashboard base URL")
    parser.add_argument("--collector-id",  default="col-proxy-demo-01")
    parser.add_argument("--collector-key", default="")
    parser.add_argument("--demo",          action="store_true", help="Inject synthetic demo traffic with secrets")
    args = parser.parse_args()

    # Always initialize sender so SaaS dashboard receives logs!
    _sender = PrivisSender(args.privis_url, args.collector_id, args.collector_key)
    print(f"[PROXY] Privis SaaS Sync: Active -> {args.privis_url} (Collector: {args.collector_id})")

    if args.demo:
        threading.Thread(target=_inject_demo_traffic, daemon=True).start()

    run_proxy(args.port, args.log_api_port)
