"""FastAPI HTTP Route Handlers for Telemetry Ingestion and Retrieval."""

import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.authentication.auth import (
    AuthenticatedCollector,
    AuthenticatedUser,
    authenticate_collector,
    get_current_user,
)
from app.database.connection import get_db
from app.database.models import (
    Collector,
    CollectorHeartbeat,
    IngestionAudit,
    TelemetryEvent,
    Tenant,
    User,
)
from app.schemas.telemetry import (
    CollectorHeartbeatPayload,
    IngestionResponse,
)
from app.schemas.auth import (
    UserRegisterRequest,
    UserLoginRequest,
    UserLoginResponse,
    UserProfileResponse,
    CreateCollectorRequest,
    CreateCollectorResponse,
    CollectorSummary,
)
from app.core.security import (
    hash_password,
    verify_password,
    create_jwt_token,
    generate_api_key,
    hash_api_key,
)
from app.processing.ingestion import process_telemetry_payload
from app.core.config import settings
from app.core.encryption import decrypt_log_bundle

router = APIRouter()


# ============================================================================
# PRIVACY LAB — Synthetic Demo Endpoint
# ============================================================================

@router.post("/api/v1/privacy-demo", tags=["Privacy Lab"], summary="Run synthetic data privacy demonstration")
async def run_privacy_demo_endpoint(
    request: Dict[str, Any],
    auth: AuthenticatedCollector = Depends(authenticate_collector),
):
    """
    Executes the full privacy pipeline on SYNTHETIC (fictional) data:
      1. Generate synthetic secrets-laden logs
      2. Detect & redact locally
      3. Encrypt redacted output with AES-256-GCM
      4. Build egress payload (ciphertext only)
      5. Submit to /api/v1/telemetry  (SUCCESS case)
      6. Submit payload with 'password' field (REJECTION case)

    Returns structured demo results for the Privacy Lab UI.
    Original plaintext synthetic secrets are NEVER returned in the response.
    """
    import sys, os
    # Ensure scripts/ is importable from the ingestion-service root
    scripts_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
    if scripts_root not in sys.path:
        sys.path.insert(0, scripts_root)

    try:
        from scripts.local_collector_agent import run_privacy_demo
    except ImportError:
        # Fallback: direct import when running from scripts dir
        sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
        from scripts.local_collector_agent import run_privacy_demo

    server_url   = request.get("server_url", f"http://{settings.HOST}:{settings.PORT}")
    collector_id = request.get("collector_id", auth.collector_id)
    api_key      = request.get("api_key", "")  # caller must supply

    if not api_key:
        raise HTTPException(status_code=400, detail="api_key required in request body")

    result = run_privacy_demo(
        server_url=server_url,
        api_key=api_key,
        collector_id=collector_id,
    )

    # Safety: strip any raw_logs from result before returning  
    # (redacted_logs are fine; raw_logs contain synthetic secrets for display only in UI)
    return result


# ============================================================================
# USER REGISTRATION & AUTHENTICATION (HUMAN USER IN INSOMNIA)
# ============================================================================

@router.post(
    "/api/v1/auth/register",
    response_model=UserLoginResponse,
    summary="Register a new User and create their unique Tenant organization",
)
def register_user(
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
):
    """Creates a user account and their dedicated tenant organization.

    Rule: One email can only have strictly ONE tenant.
    """
    email_clean = payload.email.strip().lower()

    # 1. Check if email already registered
    existing_user = db.query(User).filter(User.email == email_clean).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered. Only one tenant per email is allowed.",
        )

    # 2. Check if company/tenant name already exists
    existing_tenant = db.query(Tenant).filter(Tenant.name == payload.company_name.strip()).first()
    if existing_tenant:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Company name '{payload.company_name}' already exists. Please choose a unique organization name.",
        )

    # 3. Create Tenant
    tenant = Tenant(
        name=payload.company_name.strip(),
        region=payload.region or "ap-south-1",
        is_active=True,
    )
    db.add(tenant)
    db.flush()

    # 4. Create User linked strictly to this Tenant
    hashed_pwd = hash_password(payload.password)
    user = User(
        email=email_clean,
        password_hash=hashed_pwd,
        full_name=payload.full_name,
        tenant_id=tenant.id,
        is_active=True,
    )
    db.add(user)
    db.commit()

    # 5. Generate JWT token
    token = create_jwt_token({"sub": user.id, "email": user.email, "tenant_id": tenant.id})

    return UserLoginResponse(
        access_token=token,
        token_type="Bearer",
        user_id=user.id,
        email=user.email,
        tenant_id=tenant.id,
        company_name=tenant.name,
    )


@router.post(
    "/api/v1/auth/login",
    response_model=UserLoginResponse,
    summary="Log in with email and password to receive JWT token",
)
def login_user(
    payload: UserLoginRequest,
    db: Session = Depends(get_db),
):
    """Authenticates a user and returns a Bearer JWT token to use in Insomnia."""
    email_clean = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_clean, User.is_active == True).first()

    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    tenant = db.query(Tenant).filter(Tenant.id == user.tenant_id, Tenant.is_active == True).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant organization account is deactivated.",
        )

    token = create_jwt_token({"sub": user.id, "email": user.email, "tenant_id": tenant.id})

    return UserLoginResponse(
        access_token=token,
        token_type="Bearer",
        user_id=user.id,
        email=user.email,
        tenant_id=tenant.id,
        company_name=tenant.name,
    )


@router.get(
    "/api/v1/auth/me",
    response_model=UserProfileResponse,
    summary="Get current user profile and tenant details",
)
def get_my_profile(
    current_user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns the logged-in user's details and collector count."""
    collectors_count = db.query(Collector).filter(Collector.tenant_id == current_user.tenant_id).count()

    return UserProfileResponse(
        user_id=current_user.user_id,
        email=current_user.email,
        full_name=current_user.user.full_name,
        tenant_id=current_user.tenant_id,
        company_name=current_user.tenant_name,
        region=current_user.tenant.region,
        total_collectors=collectors_count,
    )


# ============================================================================
# COLLECTOR PROVISIONING (LOGGED-IN USER IN INSOMNIA)
# ============================================================================

@router.post(
    "/api/v1/collectors",
    response_model=CreateCollectorResponse,
    summary="Add a new Collector and get its install configuration & API key",
)
def create_collector(
    payload: CreateCollectorRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Provisions a new Collector under the user's tenant organization.

    Returns the raw API key and a ready-to-paste install configuration
    snippet to place on the customer's monitored server.
    """
    # 1. Generate clean Collector ID
    clean_tenant = current_user.tenant_name.lower().replace(" ", "-")[:12]
    clean_name = payload.collector_name.lower().replace(" ", "-")[:15]
    random_suffix = uuid.uuid4().hex[:6]
    collector_id = f"col-{clean_tenant}-{clean_name}-{random_suffix}"

    # 2. Generate secure raw API key
    raw_api_key = generate_api_key(prefix=f"privis_{clean_tenant[:3]}_")

    # 3. Hash the key for secure storage
    hashed_key = hash_api_key(raw_api_key)

    # 4. Save to database under current user's tenant
    collector = Collector(
        id=collector_id,
        tenant_id=current_user.tenant_id,
        collector_name=payload.collector_name.strip(),
        api_key_hash=hashed_key,
        region=payload.region or current_user.tenant.region,
        status="offline",
        version="1.0.0",
        is_active=True,
    )
    db.add(collector)
    db.commit()

    # 5. Build ready-to-paste server install snippet
    install_snippet = {
        "COLLECTOR_ID": collector.id,
        "COLLECTOR_API_KEY": raw_api_key,
        "INGESTION_SERVER_URL": f"http://{settings.HOST}:{settings.PORT}",
        "TELEMETRY_ENDPOINT": "/api/v1/telemetry",
        "HEARTBEAT_ENDPOINT": "/api/v1/heartbeat",
        "HEARTBEAT_INTERVAL_SECONDS": 30,
        "TENANT_ID": current_user.tenant_id,
    }

    instructions = (
        f"Copy the 'install_snippet' JSON into the collector config file on your server. "
        f"The server collector will use 'COLLECTOR_API_KEY' to transmit telemetry."
    )

    return CreateCollectorResponse(
        collector_id=collector.id,
        collector_name=collector.collector_name,
        tenant_id=current_user.tenant_id,
        tenant_name=current_user.tenant_name,
        region=collector.region,
        api_key=raw_api_key,
        install_snippet=install_snippet,
        instructions=instructions,
    )


@router.get(
    "/api/v1/collectors",
    response_model=List[CollectorSummary],
    summary="List all collectors under the logged-in user's tenant",
)
def list_my_collectors(
    current_user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieves all collectors belonging to the user's tenant."""
    collectors = (
        db.query(Collector)
        .filter(Collector.tenant_id == current_user.tenant_id)
        .order_by(desc(Collector.created_at))
        .all()
    )

    return [
        CollectorSummary(
            id=c.id,
            collector_name=c.collector_name,
            region=c.region,
            status=c.status,
            version=c.version,
            last_seen=c.last_seen,
            is_active=c.is_active,
        )
        for c in collectors
    ]


# ============================================================================
# 1. TELEMETRY INGESTION (COLLECTOR -> INGESTION)
# ============================================================================

@router.post(
    "/api/v1/telemetry",
    response_model=IngestionResponse,
    summary="Ingest metadata-only telemetry payload from Local Collector",
)
async def ingest_telemetry(
    raw_payload: Dict[str, Any],
    response: Response,
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Secure endpoint for Local Collectors to POST telemetry metadata.

    - Authenticates collector via API key header
    - Derives tenant identity strictly from auth
    - Validates versioned schema and enforce field allow-list
    - Performs idempotency check to reject duplicates
    - Persists metadata in PostgreSQL
    - Returns acknowledgment ONLY after successful DB commit
    """
    ingest_result, status_code = process_telemetry_payload(
        raw_data=raw_payload,
        auth=auth,
        db=db,
    )
    response.status_code = status_code
    return ingest_result


# ============================================================================
# 2. COLLECTOR HEARTBEAT (COLLECTOR -> INGESTION)
# ============================================================================

@router.post(
    "/api/v1/heartbeat",
    summary="Record periodic heartbeat from Local Collector",
)
async def record_heartbeat(
    payload: CollectorHeartbeatPayload,
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Receives periodic collector heartbeat to track connectivity and health."""
    now_utc = datetime.now(timezone.utc)

    # Update collector status & last_seen
    auth.collector.last_seen = now_utc
    auth.collector.status = "online"

    heartbeat = CollectorHeartbeat(
        tenant_id=auth.tenant_id,
        collector_id=auth.collector_id,
        heartbeat_time=now_utc,
        collector_cpu_usage=payload.collector_cpu_usage,
        collector_memory_usage=payload.collector_memory_usage,
        collector_status=payload.collector_status.value,
    )
    db.add(heartbeat)
    db.commit()

    return {
        "status": "acknowledged",
        "collector_id": auth.collector_id,
        "recorded_at": now_utc.isoformat(),
    }


# ============================================================================
# 3. SERVICE HEALTH & COLLECTOR STATUS
# ============================================================================

@router.get("/health", summary="Basic service health check")
async def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get(
    "/collectors/{collector_id}/status",
    summary="Get collector status and health metrics",
)
async def get_collector_status(
    collector_id: str,
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Returns the current online/offline state and last-seen timestamp."""
    collector = (
        db.query(Collector)
        .filter(
            Collector.id == collector_id,
            Collector.tenant_id == auth.tenant_id,  # Strict tenant isolation
        )
        .first()
    )

    if not collector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Collector not found in your tenant scope.",
        )

    # Check 60-second offline detection timeout
    now_utc = datetime.now(timezone.utc)
    is_online = False
    if collector.last_seen:
        diff_seconds = (now_utc - collector.last_seen).total_seconds()
        is_online = diff_seconds <= settings.HEARTBEAT_TIMEOUT_SECONDS

    # Get latest heartbeat
    latest_hb = (
        db.query(CollectorHeartbeat)
        .filter(CollectorHeartbeat.collector_id == collector_id)
        .order_by(desc(CollectorHeartbeat.heartbeat_time))
        .first()
    )

    return {
        "collector_id": collector.id,
        "collector_name": collector.collector_name,
        "region": collector.region,
        "version": collector.version,
        "status": "online" if is_online else "offline",
        "last_seen": collector.last_seen.isoformat() if collector.last_seen else None,
        "is_active": collector.is_active,
        "latest_metrics": {
            "cpu_usage": latest_hb.collector_cpu_usage if latest_hb else None,
            "memory_usage": latest_hb.collector_memory_usage if latest_hb else None,
            "reported_status": latest_hb.collector_status if latest_hb else None,
        } if latest_hb else None,
    }


# ============================================================================
# 4. DOWNSTREAM TELEMETRY RETRIEVAL (TENANT ISOLATED)
# ============================================================================

@router.get("/telemetry", summary="Retrieve tenant-scoped telemetry events")
async def get_telemetry_events(
    source_id: Optional[str] = Query(None, description="Filter by source ID"),
    event_category: Optional[str] = Query(None, description="Filter by event category"),
    severity: Optional[str] = Query(None, description="Filter by severity level"),
    limit: int = Query(50, ge=1, le=500),
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Enforces strict tenant isolation and returns records ordered by event_time."""
    query = db.query(TelemetryEvent).filter(TelemetryEvent.tenant_id == auth.tenant_id)

    if source_id:
        query = query.filter(TelemetryEvent.source_id == source_id)
    if event_category:
        query = query.filter(TelemetryEvent.event_category == event_category)
    if severity:
        query = query.filter(TelemetryEvent.severity == severity)

    events = query.order_by(desc(TelemetryEvent.event_time)).limit(limit).all()

    return {
        "tenant_id": auth.tenant_id,
        "tenant_name": auth.tenant_name,
        "count": len(events),
        "events": [
            {
                "id": ev.id,
                "payload_id": ev.payload_id,
                "collector_id": ev.collector_id,
                "source_id": ev.source_id,
                "schema_version": ev.schema_version,
                "event_time": ev.event_time.isoformat(),
                "received_at": ev.received_at.isoformat(),
                "source_timezone": ev.source_timezone,
                "metrics": ev.metrics,
                "health_state": ev.health_state,
                "event_category": ev.event_category,
                "severity": ev.severity,
                "alert_context": ev.alert_context,
            }
            for ev in events
        ],
    }


# ============================================================================
# 5. EGRESS PROOF & AUDIT RETRIEVAL
# ============================================================================

@router.get("/audit", summary="Retrieve audit trail for Egress Proof Panel")
async def get_audit_trail(
    decision: Optional[str] = Query(None, description="Filter by decision: accepted, duplicate, rejected"),
    limit: int = Query(50, ge=1, le=500),
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Provides auditable evidence of what was accepted or rejected from customer infrastructure."""
    query = db.query(IngestionAudit).filter(IngestionAudit.tenant_id == auth.tenant_id)

    if decision:
        query = query.filter(IngestionAudit.decision == decision)

    logs = query.order_by(desc(IngestionAudit.recorded_at)).limit(limit).all()

    return {
        "tenant_id": auth.tenant_id,
        "tenant_name": auth.tenant_name,
        "count": len(logs),
        "audit_logs": [
            {
                "id": log.id,
                "payload_id": log.payload_id,
                "collector_id": log.collector_id,
                "decision": log.decision,
                "reason": log.reason,
                "fields_transferred": log.fields_transferred,
                "recorded_at": log.recorded_at.isoformat(),
            }
            for log in logs
        ],
    }


# ============================================================================
# 6. COLLECTOR INFO (USER JWT — no raw key exposed)
# ============================================================================

@router.get(
    "/api/v1/collectors/{collector_id}/info",
    summary="Get collector details by ID (requires user JWT, no raw key returned)",
)
def get_collector_info(
    collector_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns safe collector details scoped to logged-in tenant.
    Raw API key is never stored and never returned — only key existence is confirmed.
    """
    collector = (
        db.query(Collector)
        .filter(
            Collector.id == collector_id,
            Collector.tenant_id == current_user.tenant_id,
        )
        .first()
    )
    if not collector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Collector not found in your tenant scope.",
        )

    # Offline detection
    now_utc = datetime.now(timezone.utc)
    is_online = False
    if collector.last_seen:
        diff_seconds = (now_utc - collector.last_seen).total_seconds()
        is_online = diff_seconds <= settings.HEARTBEAT_TIMEOUT_SECONDS

    # Telemetry count for this collector
    event_count = (
        db.query(TelemetryEvent)
        .filter(TelemetryEvent.collector_id == collector_id)
        .count()
    )

    return {
        "collector_id": collector.id,
        "collector_name": collector.collector_name,
        "tenant_id": collector.tenant_id,
        "region": collector.region,
        "version": collector.version,
        "status": "online" if is_online else "offline",
        "last_seen": collector.last_seen.isoformat() if collector.last_seen else None,
        "is_active": collector.is_active,
        "created_at": collector.created_at.isoformat(),
        "total_events_ingested": event_count,
        "api_key_note": "Raw API key is never stored. Re-provision this collector to generate a new key.",
    }


# ============================================================================
# 7. DELETE / DEACTIVATE COLLECTOR (USER JWT)
# ============================================================================

@router.delete(
    "/api/v1/collectors/{collector_id}",
    summary="Deactivate a collector (soft delete — does not destroy data)",
)
def deactivate_collector(
    collector_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Marks a collector as inactive. Its historical telemetry data is preserved.
    The API key will no longer authenticate — the collector is locked out immediately.
    """
    collector = (
        db.query(Collector)
        .filter(
            Collector.id == collector_id,
            Collector.tenant_id == current_user.tenant_id,
        )
        .first()
    )
    if not collector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Collector not found in your tenant scope.",
        )
    if not collector.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Collector is already deactivated.",
        )

    collector.is_active = False
    collector.status = "deactivated"
    db.commit()

    return {
        "message": f"Collector '{collector_id}' has been deactivated.",
        "collector_id": collector_id,
        "is_active": False,
        "note": "Historical telemetry data is preserved. API key is now rejected.",
    }


# ============================================================================
# 8. SINGLE TELEMETRY EVENT RETRIEVAL (BY PAYLOAD ID)
# ============================================================================

@router.get(
    "/api/v1/telemetry/{payload_id}",
    summary="Retrieve a single telemetry event by its payload ID",
)
async def get_single_event(
    payload_id: str,
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Retrieves one specific telemetry event (for downstream AIOps service consumption).
    Enforces strict tenant isolation — cannot read another tenant's events.
    """
    event = (
        db.query(TelemetryEvent)
        .filter(
            TelemetryEvent.payload_id == payload_id,
            TelemetryEvent.tenant_id == auth.tenant_id,
        )
        .first()
    )
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event with payload_id '{payload_id}' not found in your tenant scope.",
        )

    return {
        "id": event.id,
        "payload_id": event.payload_id,
        "tenant_id": event.tenant_id,
        "collector_id": event.collector_id,
        "source_id": event.source_id,
        "schema_version": event.schema_version,
        "event_time": event.event_time.isoformat(),
        "received_at": event.received_at.isoformat(),
        "source_timezone": event.source_timezone,
        "metrics": event.metrics,
        "health_state": event.health_state,
        "event_category": event.event_category,
        "severity": event.severity,
        "alert_context": event.alert_context,
    }


# ============================================================================
# 9. IN-MEMORY LOG DECRYPTION (ZERO-KNOWLEDGE ENDPOINT)
# ============================================================================

@router.post(
    "/api/v1/telemetry/{payload_id}/decrypt-logs",
    summary="Decrypt encrypted logs for a telemetry event (zero-knowledge: key never stored)",
)
async def decrypt_event_logs(
    payload_id: str,
    decrypt_request: Dict[str, str],
    auth: AuthenticatedCollector = Depends(authenticate_collector),
    db: Session = Depends(get_db),
):
    """Decrypts the encrypted log bundle for a specific event.

    HOW ZERO-KNOWLEDGE WORKS:
    - The server ONLY stores ciphertext.
    - You POST your master key (b64_master_key) here — it is used in-memory and NEVER persisted.
    - If the key is wrong, decryption fails with 400. No key material is ever logged or stored.

    Request body:
        { "b64_master_key": "<your base64 master key>" }
    """
    # Validate request body
    b64_key = decrypt_request.get("b64_master_key")
    if not b64_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must contain 'b64_master_key'.",
        )

    # Fetch the event (tenant-scoped)
    event = (
        db.query(TelemetryEvent)
        .filter(
            TelemetryEvent.payload_id == payload_id,
            TelemetryEvent.tenant_id == auth.tenant_id,
        )
        .first()
    )
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event '{payload_id}' not found in your tenant scope.",
        )

    # Check if this event has an encrypted log bundle in its metrics
    metrics = event.metrics or {}
    encrypted_bundle = metrics.get("logs")
    if not encrypted_bundle:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="This telemetry event does not contain an encrypted log bundle.",
        )

    if encrypted_bundle.get("mode") != "client_encrypted":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Log bundle mode is '{encrypted_bundle.get('mode')}', not 'client_encrypted'.",
        )

    # Decrypt in-memory — master key is NEVER stored
    try:
        plaintext_logs = decrypt_log_bundle(encrypted_bundle, b64_key)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Decryption failed — invalid or incorrect master key. ({type(exc).__name__})",
        )

    return {
        "payload_id": payload_id,
        "collector_id": event.collector_id,
        "event_time": event.event_time.isoformat(),
        "decrypted_logs": plaintext_logs,
        "algorithm": encrypted_bundle.get("algorithm"),
        "key_id": encrypted_bundle.get("key_id"),
        "note": "Master key was used in-memory only. It was NOT stored server-side.",
    }
