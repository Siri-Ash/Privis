"""Authentication and tenant resolution for incoming collector requests."""

from typing import Optional
from fastapi import Header, HTTPException, Security, status, Depends
from sqlalchemy.orm import Session
from app.database.connection import get_db
from app.database.models import Collector, Tenant, User
from app.core.security import hash_api_key, decode_jwt_token


class AuthenticatedUser:
    """Carries the authenticated human user and their unique tenant."""

    def __init__(self, user: User, tenant: Tenant):
        self.user = user
        self.tenant = tenant
        self.user_id = user.id
        self.email = user.email
        self.tenant_id = tenant.id
        self.tenant_name = tenant.name


async def get_current_user(
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
) -> AuthenticatedUser:
    """Authenticates human users in Insomnia using their JWT Bearer token."""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header. Provide 'Authorization: Bearer <jwt_token>'.",
        )

    parts = authorization.strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header format. Expected 'Bearer <token>'.",
        )

    token = parts[1]
    payload = decode_jwt_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or corrupted authentication token. Please log in again.",
        )

    user_id = payload["sub"]
    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or deactivated.",
        )

    tenant = db.query(Tenant).filter(Tenant.id == user.tenant_id, Tenant.is_active == True).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Associated Tenant account is deactivated.",
        )

    return AuthenticatedUser(user=user, tenant=tenant)


class AuthenticatedCollector:
    """Carries the authenticated collector identity and its authoritative tenant."""

    def __init__(self, collector: Collector, tenant: Tenant):
        self.collector = collector
        self.tenant = tenant
        self.collector_id = collector.id
        self.tenant_id = tenant.id
        self.collector_name = collector.collector_name
        self.tenant_name = tenant.name


async def authenticate_collector(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
) -> AuthenticatedCollector:
    """Authenticates the incoming collector using its API key header.

    Supports:
    - X-API-Key: <raw_key>
    - Authorization: Bearer <raw_key>
    """
    raw_key: Optional[str] = None

    if x_api_key:
        raw_key = x_api_key.strip()
    elif authorization:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            raw_key = parts[1]
        else:
            raw_key = parts[0]

    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API Key. Provide via 'X-API-Key' or 'Authorization: Bearer <token>' header.",
        )

    # Compute constant-time hash
    key_hash = hash_api_key(raw_key)

    # Query collector by hash
    collector = (
        db.query(Collector)
        .filter(Collector.api_key_hash == key_hash, Collector.is_active == True)
        .first()
    )

    if not collector:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or deactivated Collector API key.",
        )

    # Derive tenant directly from database relationship (NEVER trust payload)
    tenant = db.query(Tenant).filter(Tenant.id == collector.tenant_id, Tenant.is_active == True).first()
    if not tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Associated Tenant account is inactive or not found.",
        )

    return AuthenticatedCollector(collector=collector, tenant=tenant)
