"""List all registered tenants and collectors from the database."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal
from app.database.models import Tenant, Collector


def list_all():
    db = SessionLocal()
    try:
        tenants = db.query(Tenant).all()
        print("=" * 70)
        print("REGISTERED TENANTS AND COLLECTORS")
        print("=" * 70)

        if not tenants:
            print("No tenants registered yet. Run scripts/init_db.py or scripts/register_collector.py")
            return

        for t in tenants:
            print(f"\nTENANT: {t.name} (ID: {t.id}, Region: {t.region}, Active: {t.is_active})")
            collectors = db.query(Collector).filter(Collector.tenant_id == t.id).all()
            if not collectors:
                print("  └── (No collectors registered)")
            for c in collectors:
                print(f"  └── Collector: {c.collector_name}")
                print(f"      ID       : {c.id}")
                print(f"      Status   : {c.status}")
                print(f"      Region   : {c.region}")
                print(f"      Last Seen: {c.last_seen if c.last_seen else 'Never'}")
                print(f"      Active   : {c.is_active}")
                print(f"      Hash     : {c.api_key_hash[:20]}...")
        print("=" * 70)
    finally:
        db.close()


if __name__ == "__main__":
    list_all()
