import httpx
import time

client = httpx.Client(verify=False, trust_env=False, timeout=8.0)

# 1. Search through proxy gateway
r = client.get("http://127.0.0.1:8899/search?q=how+to+connect+postgresql://admin:SecretPass999@db.prod:5432/main+api_key=sk_live_123456789", follow_redirects=False)
print("1. Search Status (302):", r.status_code, "Redirect Target:", r.headers.get("location"))

# 2. Wait for background flush
time.sleep(3)

# 3. Check proxy agent log API directly
logs = client.get("http://127.0.0.1:8900/proxy-logs").json()
print("2. Proxy Log Buffer Count:", len(logs))
for l in logs[-2:]:
    print("   ->", l.get("method"), l.get("host"), "| Secrets:", l.get("secrets_detected"), "| Redacted:", l.get("redacted"), "| Types:", l.get("detected_types"))

# 4. Check Privis SaaS DB API
saas = client.get("https://localhost:8443/api/proxy-logs").json()
print("3. SaaS DB Records:", len(saas.get("logs", [])))
print("4. SaaS Total Secrets Detected:", saas.get("total_secrets_detected", 0))
print("5. SaaS Total Redacted Requests:", saas.get("redacted_count", 0))
