"""Database initialization script.

Creates the database and tables if they do not exist.
Optionally seeds default demo tenants and collectors with ready-to-use API keys.
"""

import os
import sys
from urllib.parse import urlparse

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from sqlalchemy import create_engine, text
from app.core.config import settings
from app.core.security import hash_api_key, generate_api_key, hash_password
from app.database.models import Base, Tenant, Collector, TelemetrySource, User
from app.database.connection import engine, SessionLocal


def ensure_postgres_database_exists(db_url: str):
    """If using PostgreSQL, connects to maintenance db 'postgres' and creates target db if missing."""
    if not db_url.startswith("postgresql"):
        return

    # Parse target database name
    parsed = urlparse(db_url)
    target_db = parsed.path.lstrip("/")
    if not target_db:
        return

    # Connection URL pointing to default 'postgres' maintenance database
    maintenance_url = db_url.rsplit("/", 1)[0] + "/postgres"

    try:
        maintenance_engine = create_engine(maintenance_url, isolation_level="AUTOCOMMIT")
        with maintenance_engine.connect() as conn:
            check_sql = text("SELECT 1 FROM pg_database WHERE datname = :dbname")
            result = conn.execute(check_sql, {"dbname": target_db}).scalar()
            if not result:
                print(f"[DB INIT] Target PostgreSQL database '{target_db}' does not exist. Creating...")
                conn.execute(text(f'CREATE DATABASE "{target_db}"'))
                print(f"[DB INIT] Database '{target_db}' created successfully.")
            else:
                print(f"[DB INIT] PostgreSQL database '{target_db}' already exists.")
        maintenance_engine.dispose()
    except Exception as exc:
        print(f"[DB INIT] Warning: Could not verify/create PostgreSQL database automatically: {exc}")
        print("[DB INIT] Continuing with standard connection attempt...")


def init_database(seed_demo_data: bool = True):
    print("=" * 60)
    print("PRIVIS AIOps OBSERVABILITY — DATABASE INITIALIZATION")
    print(f"Target URL: {settings.DATABASE_URL}")
    print("=" * 60)

    # 1. Ensure Postgres DB exists if using PostgreSQL
    ensure_postgres_database_exists(settings.DATABASE_URL)

    # 2. Create tables if not exist
    print("[DB INIT] Creating tables if they do not exist...")
    Base.metadata.create_all(bind=engine)
    print("[DB INIT] All 7 tables verified / created:")
    print("  - tenants")
    print("  - users")
    print("  - collectors")
    print("  - telemetry_sources")
    print("  - telemetry_events")
    print("  - collector_heartbeats")
    print("  - ingestion_audit")

    # 3. Seed initial demo tenants and collectors
    if seed_demo_data:
        db = SessionLocal()
        try:
            existing_tenant = db.query(Tenant).first()
            if existing_tenant:
                print("[DB INIT] Existing data detected. Skipping demo seeding.")
                collectors = db.query(Collector).all()
                print(f"[DB INIT] Found {len(collectors)} registered collectors.")
                return

            print("\n[DB INIT] Seeding initial demo Tenants and Collectors...")

            # Tenant 1: Flipkart
            tenant_1 = Tenant(
                name="Flipkart",
                region="ap-south-1",
            )
            db.add(tenant_1)
            db.flush()

            # User 1 for Flipkart
            user_1 = User(
                email="admin@flipkart.com",
                password_hash=hash_password("Flipkart123!"),
                full_name="Flipkart Admin",
                tenant_id=tenant_1.id,
            )
            db.add(user_1)

            # Collector 1 for Flipkart: Bengaluru
            api_key_1 = "privis_key_flipkart_bengaluru_secret"
            collector_1 = Collector(
                id="col-flipkart-blr-01",
                tenant_id=tenant_1.id,
                collector_name="Flipkart Bengaluru DC Collector",
                api_key_hash=hash_api_key(api_key_1),
                region="bengaluru",
                status="offline",
                version="1.0.0",
            )
            db.add(collector_1)

            # Pre-register a sample telemetry source
            source_1 = TelemetrySource(
                tenant_id=tenant_1.id,
                collector_id=collector_1.id,
                source_id="server-blr-prod-01",
                source_type="server",
                source_name="Flipkart Checkout Prod Server 01",
            )
            db.add(source_1)

            # Tenant 2: Amazon
            tenant_2 = Tenant(
                name="Amazon",
                region="ap-south-1",
            )
            db.add(tenant_2)
            db.flush()

            # User 2 for Amazon
            user_2 = User(
                email="admin@amazon.com",
                password_hash=hash_password("Amazon123!"),
                full_name="Amazon Admin",
                tenant_id=tenant_2.id,
            )
            db.add(user_2)

            # Collector 2 for Amazon: Mumbai
            api_key_2 = "privis_key_amazon_mumbai_secret"
            collector_2 = Collector(
                id="col-amazon-mum-01",
                tenant_id=tenant_2.id,
                collector_name="Amazon Mumbai AWS Collector",
                api_key_hash=hash_api_key(api_key_2),
                region="mumbai",
                status="offline",
                version="1.0.0",
            )
            db.add(collector_2)

            db.commit()

            print("\n[DB INIT] Demo data seeded successfully!")
            print("-" * 60)
            print("DEMO CREDENTIALS FOR TESTING POST REQUESTS:")
            print(f"Tenant 1: {tenant_1.name} (ID: {tenant_1.id})")
            print(f"  Collector ID : {collector_1.id}")
            print(f"  Raw API Key  : {api_key_1}")
            print(f"  API Key Hash : {collector_1.api_key_hash}")
            print(f"  Pre-registered Source: {source_1.source_id}")
            print()
            print(f"Tenant 2: {tenant_2.name} (ID: {tenant_2.id})")
            print(f"  Collector ID : {collector_2.id}")
            print(f"  Raw API Key  : {api_key_2}")
            print(f"  API Key Hash : {collector_2.api_key_hash}")
            print("-" * 60)

        except Exception as e:
            db.rollback()
            print(f"[DB INIT] Error seeding data: {e}")
            raise
        finally:
            db.close()


if __name__ == "__main__":
    init_database()
