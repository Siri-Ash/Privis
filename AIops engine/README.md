# Privis Intelligent AIOps Engine
### CICADA 2026 | Enterprise AI-Powered Observability Platform

The **Privis AIOps Engine** is the intelligent analytics, machine learning, and reasoning layer of the Privis observability platform. It operates as an asynchronous, independent consumer of telemetry stored in PostgreSQL by the Privis Ingestion Service.

---

## Architecture Overview

```
Customer Infrastructure (Local Collector)
                  │
                  ▼ (HTTP POST with X-API-Key)
Ingestion Pipeline Service (Port 8000)
                  │
                  ▼
PostgreSQL 18 Database (aiops_observability)
  - telemetry_events (Source of Truth)
                  │
                  ▼ (Incremental Claim via Checkpoints)
Privis AIOps Background Worker
  │
  ├── 1. Preprocessing & Normalization (v1.0 & v2.0 JSONB)
  ├── 2. Statistical Baselines (Median, MAD, Rolling Windows)
  ├── 3. 3-Tier Anomaly Detection:
  │      ├── Robust Z-Score (Spikes & Sudden Drops)
  │      ├── EWMA (Gradual Drifts & Sustained Trends)
  │      └── Isolation Forest (Multivariate Outliers)
  ├── 4. Event Correlation (Noise reduction & cascading failure grouping)
  ├── 5. Incident Lifecycle Engine (Open, Investigating, Resolved)
  ├── 6. Root Cause Analysis (Lead-lag sequence evidence)
  └── 7. AI Explanations & Recommendations (Pydantic-validated)
                  │
                  ▼
PostgreSQL AIOps Tables
  ├── aiops_processing_checkpoints
  ├── aiops_anomalies
  ├── aiops_incidents
  ├── aiops_incident_events
  ├── aiops_recommendations
  └── aiops_model_metadata
                  │
                  ▼
AIOps REST API & Live Dashboard (Port 8001)
```

---

## Getting Started

### 1. Requirements & Setup
- Python 3.12+ (tested on Python 3.14.2)
- PostgreSQL 18 running on port `5432` with database `aiops_observability`

```powershell
cd "c:\ALL PROJECTS\Privis\AIops engine"
.venv\Scripts\activate
```

### 2. Database Migrations
To verify or initialize the 6 non-destructive AIOps tables:
```powershell
.venv\Scripts\python.exe scripts\migrate_aiops_tables.py
```

### 3. Run Automated Tests
```powershell
.venv\Scripts\python.exe tests\run_all_tests.py
```
Runs all 5 test suites:
- Database reader & checkpointing
- Telemetry preprocessing & normalization
- Anomaly detectors (Z-Score, EWMA, Isolation Forest)
- End-to-end ingestion-to-incident pipeline
- AIOps REST API endpoints

### 4. Start Background Worker Daemon
Processes newly ingested telemetry continuously:
```powershell
.venv\Scripts\python.exe app\workers\telemetry_worker.py
```

### 5. Start AIOps REST API & Dashboard
```powershell
.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload
```
- **Web Dashboard**: `http://localhost:8001/dashboard`
- **Swagger Interactive API**: `http://localhost:8001/docs`

---

## API Surface

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Service health status |
| `GET` | `/api/v1/aiops/anomalies` | List tenant-scoped anomalies with filters |
| `GET` | `/api/v1/aiops/anomalies/{id}` | Detailed anomaly record with evidence |
| `GET` | `/api/v1/aiops/anomalies/summary` | Breakdown by severity & anomalous metrics |
| `GET` | `/api/v1/aiops/incidents` | List correlated operational incidents |
| `GET` | `/api/v1/aiops/incidents/{id}` | Incident view with root cause & linked anomalies |
| `PATCH` | `/api/v1/aiops/incidents/{id}` | Update status (`acknowledged`, `investigating`, `resolved`) |
| `GET` | `/api/v1/aiops/incidents/{id}/timeline` | Chronological anomaly progression |
| `GET` | `/api/v1/aiops/incidents/{id}/recommendations` | AI-generated root cause & action steps |
| `POST` | `/api/v1/aiops/incidents/{id}/recommendations/regenerate` | Re-run AI reasoning |
| `GET` | `/api/v1/aiops/analytics/overview` | Overall health state & KPI cards |
| `GET` | `/api/v1/aiops/analytics/health` | Collector connectivity & heartbeats |
| `GET` | `/api/v1/aiops/worker/status` | Checkpoint processing backlog metrics |
