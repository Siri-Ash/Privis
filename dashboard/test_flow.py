import httpx
import time

client = httpx.Client(verify=False, trust_env=False)

# 1. Search with sensitive credentials through Collector Proxy
r = client.get("http://127.0.0.1:8899/search?q=how+to+backup+postgresql://admin:SecretPass999@db.prod:5432/main+api_key=sk_live_123456789", follow_redirects=False)
print("1. Search Status:", r.status_code)
print("   Redirect Location:", r.headers.get("location"))

# 2. Wait for collector telemetry cycle to flush logs to SaaS
time.sleep(3)

# 3. Check SaaS DB logs
r_saas = client.get("https://localhost:8443/api/proxy-logs")
d = r_saas.json()
print("2. SaaS Stored Logs Count:", len(d.get("logs", [])))
print("3. SaaS Total Secrets Detected:", d.get("total_secrets_detected", 0))
print("4. SaaS Redacted Count:", d.get("redacted_count", 0))
for log in d.get("logs", [])[-3:]:
    print("   ->", log.get("method"), log.get("host"), "| Secrets:", log.get("secrets_detected"), "| Redacted:", log.get("redacted"), "| Types:", log.get("detected_types"))
