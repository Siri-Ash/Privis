import httpx
import time
import socket

print("=== 1. Testing HTTP POST with Database URL & Secrets ===")
try:
    r = httpx.post(
        "http://httpbin.org/post",
        data={
            "app": "ecommerce-backend",
            "db_connection": "postgresql://postgres:SuperSecretRootPass2026!@10.0.0.12:5432/production_db",
            "api_key": "sk_live_9999a8b7c6d5e4f3a2b1",
            "jwt_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "admin_email": "srinath.admin@enterprise.internal"
        },
        proxies={"http://": "http://127.0.0.1:8899"},
        timeout=10
    )
    print("HTTP POST Status:", r.status_code)
except Exception as e:
    print("HTTP POST Error:", e)

print("\n=== 2. Testing Brave Guarded Search Query ===")
try:
    r_search = httpx.get(
        "http://127.0.0.1:8899/search",
        params={"q": "how to connect postgresql://admin:MySecurePass123!@db.internal:5432/main_db api_key=sk_test_51Mz..."},
        follow_redirects=False,
        timeout=10
    )
    print("Brave Search Intercept Status:", r_search.status_code, "Redirect to:", r_search.headers.get("Location"))
except Exception as e:
    print("Search Error:", e)

print("\n=== 3. Testing SOCKS5 DB Startup Packet Interception on port 8900 ===")
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("127.0.0.1", 8900))
    # SOCKS5 handshake: version 5, 1 auth method (0 = no auth)
    s.sendall(b"\x05\x01\x00")
    resp = s.recv(2)
    # SOCKS5 connect request to dummy db host (127.0.0.1:5432)
    # 0x05, 0x01 (connect), 0x00 (reserved), 0x01 (IPv4), 127.0.0.1, port 5432 (0x1538)
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x15\x38")
    resp2 = s.recv(10)
    # Send a simulated Postgres StartupMessage: length (4 bytes) + protocol 3.0 (196608) + user\0admin\0database\0prod\0password\0SecretDBPass2026\0\0
    params = b"user\x00admin\x00database\x00privis_prod\x00password\x00SecretDBPass2026\x00\x00"
    msg = (len(params) + 8).to_bytes(4, "big") + (196608).to_bytes(4, "big") + params
    s.sendall(msg)
    time.sleep(0.5)
    s.close()
    print("SOCKS5 Postgres packet sent successfully!")
except Exception as e:
    print("SOCKS5 Error:", e)

# Wait a second for collector to flush to SaaS
time.sleep(2)

print("\n=== 4. Verifying logs from Collector Buffer & SaaS Database ===")
try:
    buf = httpx.get("http://127.0.0.1:8899/proxy-logs", timeout=5).json()
    print(f"Local Proxy Buffer has {len(buf)} items. Latest entries:")
    for item in buf[-3:]:
        print(f"  [{item.get('method')}] {item.get('host')} | Secrets: {item.get('secrets_detected')} | Types: {item.get('detected_types')}")
        print(f"   Safe Body: {repr(item.get('safe_req_body', ''))[:120]}")
except Exception as e:
    print("Buffer error:", e)

try:
    saas = httpx.get("https://localhost:8443/api/proxy-logs?limit=5", verify=False, timeout=5).json()
    print(f"\nSaaS DB has {saas.get('total_requests')} total logs, {saas.get('total_secrets_detected')} total secrets detected.")
    for item in saas.get("logs", [])[-3:]:
        print(f"  [{item.get('method')}] {item.get('host')} | Secrets: {item.get('secrets_detected')} | Redacted: {item.get('redacted')}")
        print(f"   Safe Body: {repr(item.get('safe_req_body', ''))[:120]}")
except Exception as e:
    print("SaaS DB error:", e)
