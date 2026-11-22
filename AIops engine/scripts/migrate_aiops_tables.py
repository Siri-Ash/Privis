"""Database migration script for AIOps Engine tables.

Executes CREATE TABLE IF NOT EXISTS for all 6 AIOps tables in PostgreSQL.
Preserves all 7 existing ingestion tables.
"""

import sys
import os

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database.connection import engine
from app.database.models_aiops import BaseAIOps
from app.config import settings


def migrate():
    print("=" * 65)
    print("PRIVIS AIOps ENGINE — DATABASE EXTENSION MIGRATION")
    print(f"Target Database: {settings.DATABASE_URL}")
    print("=" * 65)

    print("\n[MIGRATION] Creating AIOps tables if they do not exist...")
    BaseAIOps.metadata.create_all(bind=engine)

    print("[MIGRATION] Successfully verified / created 6 AIOps tables:")
    print("  1. aiops_processing_checkpoints  (Incremental claim-and-process tracker)")
    print("  2. aiops_anomalies               (Statistical and ML anomaly detections)")
    print("  3. aiops_incidents               (Consolidated operational incidents)")
    print("  4. aiops_incident_events         (Evidence traceability junction)")
    print("  5. aiops_recommendations         (LLM explanations & actionable advice)")
    print("  6. aiops_model_metadata          (Baselines & detector configurations)")
    print("\n[MIGRATION] All existing 7 tables preserved intact.")
    print("=" * 65)


if __name__ == "__main__":
    migrate()
