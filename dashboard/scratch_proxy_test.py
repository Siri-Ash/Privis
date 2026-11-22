import httpx, json, time

proxy = "http://127.0.0.1:8899"

tests = [
    ("GET", "http://httpbin.org/get?api_key=sk-FAKESECRET-9999&user=john@example.com", None),
    ("POST", "http://httpbin.org/post", {
        "password": "SuperSecret_Demo99",
        "token": "bearer_eyJhbGciOiJIUzI1NiJ9.fake.token",
        "db_url": "postgresql://admin:FakePass123@db.prod.internal:5432/customers",
        "cpu_usage": 72.5,
        "ram_usage": 61.2,
    }),
    ("GET", "http://httpbin.org/headers", None),
]

for method, url, body in tests:
    try:
        r = httpx.request(method, url, proxy=proxy, json=body, timeout=12, verify=False)
        print(f"{method} {url[:60]}... -> {r.status_code}")
    except Exception as e:
        print(f"FAIL: {e}")

time.sleep(1)
# Check local log API
try:
    resp = httpx.get("http://127.0.0.1:8900/proxy-logs", timeout=5)
    logs = resp.json()
    print(f"\nProxy captured {len(logs)} log(s)")
    for l in logs[-5:]:
        m = l.get("method", "?")
        h = l.get("host", "?")
        s = l.get("secrets_detected", 0)
        red = l.get("redacted", False)
        types = l.get("detected_types", [])
        print(f"  [{m}] {h} | secrets={s} | redacted={red} | types={types}")
except Exception as e:
    print("Log API error:", e)
