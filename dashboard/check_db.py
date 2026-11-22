from server import SessionLocal, ProxyLog
db = SessionLocal()
count_8443 = db.query(ProxyLog).filter(ProxyLog.host.ilike("%8443%")).count()
count_redacted = db.query(ProxyLog).filter(ProxyLog.redacted == True).count()
total = db.query(ProxyLog).count()
print(f"Total Proxy Logs in SaaS DB: {total}")
print(f"8443 Dashboard noise entries (must be 0): {count_8443}")
print(f"Redacted sensitive queries/traffic: {count_redacted}")
for r in db.query(ProxyLog).filter(ProxyLog.redacted == True).all()[-3:]:
    print(f"  -> [{r.method}] {r.host} | Secrets: {r.secrets_detected} | Types: {r.detected_types}")
    print(f"     Cleaned query: {r.safe_req_body[:100]}")
