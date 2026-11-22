import psycopg2, json, sys

conn = psycopg2.connect(host='localhost', port=5432, dbname='aiops_observability', user='postgres', password='root')
cur = conn.cursor()

# Check users table columns
cur.execute("SELECT column_name FROM information_schema.columns WHERE table_name='users'")
print('users cols:', [r[0] for r in cur.fetchall()])

# Get user emails
cur.execute('SELECT email, tenant_id FROM users LIMIT 5')
for r in cur.fetchall():
    print('user:', r)

# Check latest process data in DB
cur.execute("SELECT metrics FROM telemetry_events ORDER BY event_time DESC LIMIT 1")
row = cur.fetchone()
if row:
    m = row[0]
    chk = m.get('checklist', m)
    procs = chk.get('processes', [])
    print('procs in DB:', len(procs))
    for p in procs[:10]:
        print(f"  {p.get('name')} cpu={p.get('cpu_percent')}")
else:
    print('No telemetry events found')

conn.close()
