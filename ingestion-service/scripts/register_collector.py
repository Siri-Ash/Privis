"""CLI script to register a new collector for a tenant and generate its API key."""

import argparse
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal, create_tables_if_not_exist
from app.database.models import Tenant, Collector
from app.core.security import hash_api_key, generate_api_key


def register_new_collector(
    tenant_name: str,
    collector_name: str,
    region: str = "ap-south-1",
    collector_id: str = None,
):
    create_tables_if_not_exist()
    db = SessionLocal()

    try:
        # 1. Find or create tenant
        tenant = db.query(Tenant).filter(Tenant.name == tenant_name).first()
        if not tenant:
            tenant = Tenant(name=tenant_name, region=region)
            db.add(tenant)
            db.flush()
            print(f"[REGISTER] Created new Tenant: '{tenant_name}' (ID: {tenant.id})")
        else:
            print(f"[REGISTER] Found existing Tenant: '{tenant_name}' (ID: {tenant.id})")

        # 2. Generate Collector ID if not provided
        if not collector_id:
            safe_tenant = tenant_name.lower().replace(" ", "-")
            safe_col = collector_name.lower().replace(" ", "-")
            collector_id = f"col-{safe_tenant}-{safe_col}"

        # Check if collector_id exists
        existing_col = db.query(Collector).filter(Collector.id == collector_id).first()
        if existing_col:
            print(f"[ERROR] Collector with ID '{collector_id}' already exists!")
            return None, None

        # 3. Generate high-entropy raw API key
        raw_api_key = generate_api_key(prefix=f"privis_{tenant_name.lower()[:3]}_")

        # 4. Hash the API key (NEVER store raw key in database)
        hashed_key = hash_api_key(raw_api_key)

        # 5. Insert new Collector record
        new_collector = Collector(
            id=collector_id,
            tenant_id=tenant.id,
            collector_name=collector_name,
            api_key_hash=hashed_key,
            region=region,
            status="offline",
            version="1.0.0",
            is_active=True,
        )
        db.add(new_collector)
        db.commit()

        print("\n" + "=" * 65)
        print("COLLECTOR REGISTERED SUCCESSFULLY!")
        print("=" * 65)
        print(f"Tenant Name  : {tenant.name} (Tenant ID: {tenant.id})")
        print(f"Collector ID : {new_collector.id}")
        print(f"Collector Name: {new_collector.collector_name}")
        print(f"Region       : {new_collector.region}")
        print(f"Status       : {new_collector.status}")
        print("-" * 65)
        print(f"RAW API KEY  : {raw_api_key}")
        print("(IMPORTANT: Store this key safely. The database only stores its hash!)")
        print("-" * 65)
        print("\nHOW TO USE IN INSOMNIA / CURL:")
        print(f"Header: X-API-Key: {raw_api_key}")
        print(f"Collector ID in payload: \"{new_collector.id}\"")
        print("=" * 65 + "\n")

        return collector_id, raw_api_key

    except Exception as e:
        db.rollback()
        print(f"[ERROR] Registration failed: {e}")
        return None, None
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Register a new Collector and generate API Key")
    parser.add_argument("--tenant", required=True, help="Tenant/Company name (e.g. Flipkart, Swiggy, Amazon)")
    parser.add_argument("--name", required=True, help="Human-readable collector name (e.g. Delhi DC Collector)")
    parser.add_argument("--region", default="ap-south-1", help="Deployment region (default: ap-south-1)")
    parser.add_argument("--id", default=None, help="Custom Collector ID (optional)")

    args = parser.parse_args()
    register_new_collector(
        tenant_name=args.tenant,
        collector_name=args.name,
        region=args.region,
        collector_id=args.id,
    )
