import httpx

client = httpx.Client(verify=False, trust_env=False)
payload = {
    "logs": [{
        "id": "test_direct_01",
        "method": "SEARCH",
        "url": "https://search.brave.com/search?q=test",
        "host": "search.brave.com",
        "path": "/search?q=test",
        "resp_status": 200,
        "secrets_detected": 1,
        "detected_types": ["API Key"],
        "redacted": True,
        "safe_req_body": "test api_key=[REDACTED]",
        "safe_resp_body": "OK"
    }]
}
r = client.post("https://localhost:8443/api/v1/proxy-logs", json=payload, headers={"X-Collector-ID": "col-proxy-demo-01"})
print("POST Status:", r.status_code, r.text)

r2 = client.get("https://localhost:8443/api/proxy-logs")
print("GET Status:", r2.status_code, len(r2.json().get("logs", [])))
print("SaaS Total Secrets:", r2.json().get("total_secrets_detected", 0))
