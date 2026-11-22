"""Direct integration tests for User Auth, Tenant Creation, and Collector Provisioning."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal, create_tables_if_not_exist
from app.database.models import User, Tenant, Collector
from app.api.endpoints import register_user, login_user, get_my_profile, create_collector, list_my_collectors
from app.schemas.auth import UserRegisterRequest, UserLoginRequest, CreateCollectorRequest
from app.authentication.auth import AuthenticatedUser, AuthenticatedCollector
from app.processing.ingestion import process_telemetry_payload


def run_tests():
    print("=" * 65)
    print("TESTING USER AUTH & COLLECTOR PROVISIONING")
    print("=" * 65)

    create_tables_if_not_exist()
    db = SessionLocal()

    try:
        # Clean test user if exists
        test_email = "tester@devops.io"
        old_u = db.query(User).filter(User.email == test_email).first()
        if old_u:
            old_t = db.query(Tenant).filter(Tenant.id == old_u.tenant_id).first()
            db.delete(old_u)
            if old_t:
                db.delete(old_t)
            db.commit()

        # 1. Test User Registration (Creates User + Unique Tenant)
        print("\n[TEST 1] User Registration & Tenant Creation...")
        reg_req = UserRegisterRequest(
            email=test_email,
            password="SecurePassword2026!",
            company_name="DevOps Solutions Inc",
            full_name="Alex DevOps",
            region="ap-south-1"
        )
        reg_res = register_user(reg_req, db)
        assert reg_res.email == test_email
        assert reg_res.company_name == "DevOps Solutions Inc"
        assert len(reg_res.access_token) > 20
        print(f" -> [PASS] Registered User ({reg_res.email}) & Tenant '{reg_res.company_name}' (ID: {reg_res.tenant_id})")

        # 2. Test One Email -> One Tenant Rule (Duplicate Email Rejection)
        print("\n[TEST 2] One Email = One Tenant Rule Enforcement...")
        try:
            register_user(reg_req, db)
            assert False, "Should have failed with duplicate email"
        except Exception as e:
            assert "already registered" in str(e).lower()
            print(" -> [PASS] Duplicate email rejected correctly: One email can only have one tenant.")

        # 3. Test User Login
        print("\n[TEST 3] User Login...")
        login_req = UserLoginRequest(email=test_email, password="SecurePassword2026!")
        login_res = login_user(login_req, db)
        assert login_res.access_token is not None
        assert login_res.company_name == "DevOps Solutions Inc"
        print(" -> [PASS] Logged in successfully; received JWT token.")

        # 4. Test User Profile Retrieval
        print("\n[TEST 4] Current User Profile...")
        user_db = db.query(User).filter(User.email == test_email).first()
        tenant_db = db.query(Tenant).filter(Tenant.id == user_db.tenant_id).first()
        auth_user = AuthenticatedUser(user=user_db, tenant=tenant_db)

        profile = get_my_profile(auth_user, db)
        assert profile.email == test_email
        assert profile.company_name == "DevOps Solutions Inc"
        assert profile.total_collectors == 0
        print(f" -> [PASS] Profile fetched: Tenant '{profile.company_name}', Total Collectors: {profile.total_collectors}")

        # 5. Test Collector Provisioning via API
        print("\n[TEST 5] Collector Provisioning (Generate ID, Key & Install Snippet)...")
        create_col_req = CreateCollectorRequest(
            collector_name="Production K8s Cluster Node",
            region="ap-south-1"
        )
        col_res = create_collector(create_col_req, auth_user, db)
        assert col_res.collector_id.startswith("col-")
        assert col_res.api_key.startswith("privis_")
        assert "COLLECTOR_API_KEY" in col_res.install_snippet
        assert col_res.install_snippet["COLLECTOR_ID"] == col_res.collector_id
        print(f" -> [PASS] Collector Provisioned:")
        print(f"    Collector ID: {col_res.collector_id}")
        print(f"    Raw API Key : {col_res.api_key}")
        print(f"    Install Config Snippet: {col_res.install_snippet}")

        # 6. Test Collector Listing
        print("\n[TEST 6] List Collectors for Tenant...")
        my_collectors = list_my_collectors(auth_user, db)
        assert len(my_collectors) == 1
        assert my_collectors[0].id == col_res.collector_id
        assert my_collectors[0].status == "offline"
        print(f" -> [PASS] Listed {len(my_collectors)} collector(s) under '{auth_user.tenant_name}'.")

        # 7. Test Telemetry Ingestion Using Newly Generated Collector API Key
        print("\n[TEST 7] Sending Telemetry with Newly Provisioned Collector Key...")
        col_db = db.query(Collector).filter(Collector.id == col_res.collector_id).first()
        auth_collector = AuthenticatedCollector(collector=col_db, tenant=tenant_db)

        telemetry_payload = {
            "schema_version": "1.0",
            "payload_id": "test-new-col-payload-01",
            "collector_id": col_res.collector_id,
            "event_time": "2026-11-20T12:00:00Z",
            "source_timezone": "Asia/Kolkata",
            "source_id": "k8s-worker-node-01",
            "metrics": {
                "cpu_usage": 42.1,
                "memory_usage": 55.4,
                "disk_usage": 30.0,
                "latency": 25.0
            },
            "health_state": "Excellent",
            "event_category": "infrastructure",
            "severity": "low",
            "alert_context": "K8s worker healthy"
        }
        ingest_res, status_code = process_telemetry_payload(telemetry_payload, auth_collector, db)
        assert status_code == 200
        assert ingest_res.status == "accepted"
        print(f" -> [PASS] Telemetry ingested successfully! Status: {ingest_res.status}, Payload ID: {ingest_res.payload_id}")

        print("\n" + "=" * 65)
        print("ALL AUTH & PROVISIONING TESTS COMPLETED WITH 100% SUCCESS!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    run_tests()
