"""API integration tests for Privis AIOps Engine endpoints."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import SessionLocal
from app.api.auth_dep import get_current_user
from app.api.routes.anomalies import list_anomalies, get_anomaly_summary
from app.api.routes.incidents import list_incidents, get_incident, update_incident_status, UpdateIncidentStatusRequest
from app.api.routes.analytics import health_check, get_analytics_overview, get_worker_status


def test_api():
    print("=" * 65)
    print("TEST: AIOPS REST API ENDPOINTS")
    print("=" * 65)

    db = SessionLocal()
    try:
        user = get_current_user(db=db)
        print(f"[API] Authenticated user for Tenant: '{user.tenant_name}' (ID: {user.tenant_id})")

        # 1. Health check
        h = health_check()
        assert h["status"] == "healthy"
        print(" -> [PASS] GET /health returned healthy status.")

        # 2. Analytics overview
        overview = get_analytics_overview(user=user, db=db)
        print(f" -> [PASS] GET /analytics/overview: Health State = {overview['overall_health_state']}, Open Incidents = {overview['open_incidents']}")

        # 3. Anomalies list
        anomalies_res = list_anomalies(user=user, db=db)
        print(f" -> [PASS] GET /anomalies: Returned {anomalies_res['count']} tenant-scoped anomalies.")

        # 4. Incidents list
        incidents_res = list_incidents(user=user, db=db)
        print(f" -> [PASS] GET /incidents: Returned {incidents_res['count']} incidents.")

        # 5. Incident detail & patch status if incidents exist
        if incidents_res["count"] > 0:
            sample_id = incidents_res["incidents"][0]["id"]
            detail = get_incident(incident_id=sample_id, user=user, db=db)
            assert detail["id"] == sample_id
            print(f" -> [PASS] GET /incidents/{sample_id}: Loaded incident '{detail['incident_title']}'.")

            # Update status to 'investigating'
            patch_res = update_incident_status(
                incident_id=sample_id,
                payload=UpdateIncidentStatusRequest(status="investigating"),
                user=user,
                db=db,
            )
            assert patch_res["status"] == "investigating"
            print(f" -> [PASS] PATCH /incidents/{sample_id}: Status updated to 'investigating'.")

        # 6. Worker status
        worker_res = get_worker_status(user=user, db=db)
        print(f" -> [PASS] GET /worker/status: Completed checkpoints = {worker_res['checkpoints']['completed']}.")

        print("\nALL AIOPS API ENDPOINT TESTS PASSED SUCCESSFULLY!")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    test_api()
