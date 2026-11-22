import httpx, time, json

# Test: POST with sensitive data body through proxy
print("=== Sending POST with secrets through proxy ===")
try:
    resp = httpx.post(
        "http://httpbin.org/post",
        data={
            "username": "admin",
            "password": "SuperSecret123",
            "api_key": "sk_live_abcdef12345",
            "db": "postgres://admin:Pass123@db.prod:5432/mydb"
        },
        proxies={"http://": "http://127.0.0.1:8899"},
        timeout=12
    )
    print(f"Status: {resp.status_code}")
except Exception as e:
    print(f"Request error: {e}")

time.sleep(1)

# Check proxy logs
print("\n=== Proxy Log Entries ===")
try:
    logs_resp = httpx.get("http://127.0.0.1:8899/proxy-logs", timeout=5)
    logs = logs_resp.json()
    print(f"Total entries: {len(logs)}")
    for l in logs[-5:]:
        print(f"\n  [{l['method']}] {l['host']} | secrets={l['secrets_detected']} | redacted={l['redacted']}")
        body = l.get("safe_req_body", "")
        if body:
            print(f"  BODY: {body[:300]}")
        types = l.get("detected_types", [])
        if types:
            print(f"  DETECTED: {types}")
except Exception as e:
    print(f"Log fetch error: {e}")
