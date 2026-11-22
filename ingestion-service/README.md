# Privis Secure Ingestion Pipeline Service (Tier 2 Central SaaS Boundary)

This service acts as the secure, metadata-only boundary between the **Tier 1 Local Collector** (in customer infrastructure) and the **Tier 2 Central SaaS Platform**.

---

## 1. System Architecture & Two Authentication Layers

There are two distinct types of authentication in this platform:

1. **Human User / Organization Admin (JWT Bearer Token):**
   * Register a user with email, password, and company name.
   * **Rule:** **One email = Strictly One Tenant**.
   * Log in to receive a JWT access token.
   * Add collectors for that tenant and receive copy-paste installation configs & API keys.

2. **Machine / Local Collector (`X-API-Key` Header):**
   * Sits on customer servers.
   * Uses its provisioned API key to send metadata-only telemetry (`POST /api/v1/telemetry`) and heartbeats (`POST /api/v1/heartbeat`).
   * The server derives tenant identity strictly from the API key hash (never trusts client payloads).

---

## 2. Complete Insomnia Testing Guide

### Step 1: Register a New User & Tenant
* **Method:** `POST`
* **URL:** `http://localhost:8000/api/v1/auth/register`
* **Header:** `Content-Type: application/json`
* **Body (JSON):**
```json
{
  "email": "admin@mycompany.com",
  "password": "MySecurePassword123!",
  "company_name": "MyCompany Corp",
  "full_name": "John Doe",
  "region": "ap-south-1"
}
```
* **Response (200 OK):**
```json
{
  "access_token": "eyJhbGciOi...",
  "token_type": "Bearer",
  "user_id": "usr-uuid-1",
  "email": "admin@mycompany.com",
  "tenant_id": "tenant-uuid-1",
  "company_name": "MyCompany Corp"
}
```
*(Copy the `access_token` for subsequent user requests).*

---

### Step 2: Login (If already registered)
* **Method:** `POST`
* **URL:** `http://localhost:8000/api/v1/auth/login`
* **Header:** `Content-Type: application/json`
* **Body (JSON):**
```json
{
  "email": "admin@mycompany.com",
  "password": "MySecurePassword123!"
}
```
Returns your `access_token`.

---

### Step 3: Add a New Collector (Provisioning)
* **Method:** `POST`
* **URL:** `http://localhost:8000/api/v1/collectors`
* **Headers:**
  * `Authorization: Bearer <your_access_token>`
  * `Content-Type: application/json`
* **Body (JSON):**
```json
{
  "collector_name": "Delhi DC Worker Node 01",
  "region": "ap-south-1"
}
```
* **Response (200 OK):**
```json
{
  "collector_id": "col-mycompany-delhi-dc-work-a1b2c3",
  "collector_name": "Delhi DC Worker Node 01",
  "tenant_id": "tenant-uuid-1",
  "tenant_name": "MyCompany Corp",
  "region": "ap-south-1",
  "api_key": "privis_myc_9f8e7d6c5b4a...",
  "install_snippet": {
    "COLLECTOR_ID": "col-mycompany-delhi-dc-work-a1b2c3",
    "COLLECTOR_API_KEY": "privis_myc_9f8e7d6c5b4a...",
    "INGESTION_SERVER_URL": "http://localhost:8000",
    "TELEMETRY_ENDPOINT": "/api/v1/telemetry",
    "HEARTBEAT_ENDPOINT": "/api/v1/heartbeat",
    "HEARTBEAT_INTERVAL_SECONDS": 30,
    "TENANT_ID": "tenant-uuid-1"
  },
  "instructions": "Copy the 'install_snippet' JSON into the collector config file on your server."
}
```
> **Notice:** The `install_snippet` can be directly copy-pasted onto the customer's server!

---

### Step 4: List All Your Collectors
* **Method:** `GET`
* **URL:** `http://localhost:8000/api/v1/collectors`
* **Header:** `Authorization: Bearer <your_access_token>`
* **Response:** Shows all collectors, their IDs, online/offline status, and last seen timestamps.

---

### Step 5: The Collector Sends Telemetry (Machine Auth)
On the server where the collector is installed:
* **Method:** `POST`
* **URL:** `http://localhost:8000/api/v1/telemetry`
* **Headers:**
  * `X-API-Key: <COLLECTOR_API_KEY_FROM_STEP_3>`
  * `Content-Type: application/json`
* **Body (JSON):**
```json
{
  "schema_version": "1.0",
  "payload_id": "msg-prod-001",
  "collector_id": "<COLLECTOR_ID_FROM_STEP_3>",
  "event_time": "2026-11-20T12:00:00Z",
  "source_timezone": "Asia/Kolkata",
  "source_id": "server-delhi-checkout-01",
  "metrics": {
    "cpu_usage": 72.4,
    "memory_usage": 60.1,
    "disk_usage": 45.0,
    "latency": 88.0
  },
  "health_state": "Good",
  "event_category": "infrastructure",
  "severity": "low",
  "alert_context": "Routine traffic observed"
}
```
* **Response:** `200 OK` with `{"status": "accepted", "payload_id": "msg-prod-001"}`.

---

### Step 6: Collector Sends Heartbeats
* **Method:** `POST`
* **URL:** `http://localhost:8000/api/v1/heartbeat`
* **Header:** `X-API-Key: <COLLECTOR_API_KEY_FROM_STEP_3>`
* **Body (JSON):**
```json
{
  "collector_id": "<COLLECTOR_ID_FROM_STEP_3>",
  "collector_cpu_usage": 10.5,
  "collector_memory_usage": 32.0,
  "collector_status": "healthy"
}
```

### Does the Local Collector need data from Ingestion?
**No.** The data flow is strictly **one-way**:
1. The **Local Collector** collects, aggregates, redacts sensitive info, and transmits metadata via **HTTP POST**.
2. The **Ingestion Service** validates the payload, enforces privacy allow-lists, checks for duplicate delivery, commits metadata to the database, and returns **only an HTTP ACK / status response** (`accepted`, `duplicate`, or `rejected`).
3. The collector does not read or depend on business data from Ingestion.

---

## 2. Telemetry Ingestion Contract (Versioned JSON)

Telemetry is sent via standard **HTTP POST** to:
`POST /api/v1/telemetry`

### Headers:
- `X-API-Key: <collector_api_key>` (or `Authorization: Bearer <collector_api_key>`)
- `Content-Type: application/json`

### Payload JSON (`schema_version: "1.0"`):
```json
{
  "schema_version": "1.0",
  "payload_id": "c1f7b4e8-8a4b-4a5e-990a-112233445566",
  "collector_id": "col-flipkart-blr-01",
  "event_time": "2026-11-20T12:00:00Z",
  "source_timezone": "Asia/Kolkata",
  "source_id": "server-blr-checkout-01",
  "metrics": {
    "cpu_usage": 88.5,
    "memory_usage": 72.1,
    "disk_usage": 60.0,
    "latency": 115.0,
    "packet_loss": 0.5,
    "bandwidth": 450.0
  },
  "health_state": "Good",
  "event_category": "infrastructure",
  "severity": "medium",
  "alert_context": "Checkout node operating within normal boundaries"
}
```

### Response (200 OK):
```json
{
  "status": "accepted",
  "payload_id": "c1f7b4e8-8a4b-4a5e-990a-112233445566",
  "received_at": "2026-11-20T12:00:01.123456Z",
  "message": "Telemetry metadata accepted and stored successfully."
}
```

If the payload is resent (duplicate retry):
```json
{
  "status": "duplicate",
  "payload_id": "c1f7b4e8-8a4b-4a5e-990a-112233445566",
  "received_at": "2026-11-20T12:00:05.123456Z",
  "message": "Payload previously ingested. Duplicate delivery acknowledged."
}
```

If an unapproved or sensitive field is present (e.g. `raw_logs`, `password`):
**HTTP 422 Unprocessable Entity**:
```json
{
  "status": "rejected",
  "payload_id": "c1f7b4e8-8a4b-4a5e-990a-112233445566",
  "received_at": "2026-11-20T12:00:01.123456Z",
  "message": "Payload validation failed: Extra inputs are not permitted"
}
```

---

## 3. Database Schema & Tables

The service manages 6 tables in PostgreSQL (or SQLite for local zero-config runs):
1. `tenants`: Multi-tenant customer organizations (Flipkart, Amazon).
2. `collectors`: Registered collectors with **hashed API keys** (raw keys are never stored).
3. `telemetry_sources`: Discovered monitored servers and applications.
4. `telemetry_events`: Approved metadata records with unique constraint `(tenant_id, payload_id)` for idempotency.
5. `collector_heartbeats`: Resource and connectivity tracking.
6. `ingestion_audit`: Audit decisions (`accepted`, `rejected`, `duplicate`) for the **Egress Proof Panel**.

---

## 4. Quick Start Guide

### Step 1: Install Dependencies
```powershell
cd ingestion-service
uv venv .venv
.venv\Scripts\activate
uv pip install fastapi uvicorn pydantic pydantic-settings sqlalchemy python-dotenv requests "psycopg[binary]" asyncpg pytest
```

### Step 2: Initialize Database and Tables
Run the database creation and seeding script:
```powershell
python scripts\init_db.py
```
This script will:
- Check if the target database exists (and create it if using PostgreSQL).
- Create all 6 tables and indexes if they don't already exist.
- Seed demo tenants and collectors with test credentials.

### Step 3: Run the Ingestion Service
```powershell
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### Step 4: Run Tests
```powershell
python tests\test_unit_and_pipeline.py
```

### Step 5: Simulate Collector Ingestion
```powershell
python scripts\simulate_collector.py
```
To test duplicate retry idempotency:
```powershell
python scripts\simulate_collector.py --test-duplicate
```
To test sensitive data rejection:
```powershell
python scripts\simulate_collector.py --test-leak
```
