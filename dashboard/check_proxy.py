import httpx, json
r = httpx.get("https://localhost:8443/api/proxy-logs?limit=20", verify=False)
data = r.json()
logs = data.get("logs", [])
print("Total in response:", len(logs))
print()
for l in logs[-10:]:
    body = l.get("safe_req_body", "") or ""
    body_preview = repr(body[:80]) if body else "(empty)"
    sec = l.get("secrets_detected", 0)
    print(f"[{l['method']:7}] {l['host']:35} sec={sec} | {body_preview}")
