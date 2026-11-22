"""JWT Authentication dependency for AIOps API endpoints."""

from typing import Optional
from fastapi import Header, HTTPException, status, Depends
from sqlalchemy.orm import Session
import jwt

from app.config import settings
from app.database.connection import get_db
from app.database.models_existing import User, Tenant


class AuthenticatedUser:
    def __init__(self, user: User, tenant: Tenant):
        self.user = user
        self.tenant = tenant
        self.user_id = user.id
        self.email = user.email
        self.tenant_id = tenant.id
        self.tenant_name = tenant.name


def get_current_user(
    authorization: Optional[str] = Header(None),
    x_tenant_id: Optional[str] = Header(None, alias="X-Tenant-ID"),
    db: Session = Depends(get_db),
) -> AuthenticatedUser:
    """Authenticates human users via JWT Bearer token or development tenant header.
    
    Strictly tenant-scoped.
    """
    auth_str = authorization if isinstance(authorization, str) else None
    tenant_str = x_tenant_id if isinstance(x_tenant_id, str) else None

    if auth_str and auth_str.startswith("Bearer "):
        token = auth_str.split(" ")[1]
        try:
            payload = jwt.decode(
                token,
                settings.JWT_SECRET_KEY,
                algorithms=[settings.JWT_ALGORITHM],
            )
            user_id = payload.get("sub")
            user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
            if not user:
                raise HTTPException(status_code=401, detail="User account not found or deactivated.")
            tenant = db.query(Tenant).filter(Tenant.id == user.tenant_id, Tenant.is_active == True).first()
            if not tenant:
                raise HTTPException(status_code=403, detail="Tenant organization is deactivated.")
            return AuthenticatedUser(user=user, tenant=tenant)
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="Invalid or expired authentication token.")

    # Development convenience: if X-Tenant-ID provided during local testing
    if tenant_str:
        tenant = db.query(Tenant).filter(Tenant.id == tenant_str).first()
        if tenant:
            user = db.query(User).filter(User.tenant_id == tenant.id).first()
            if not user:
                user = User(id="dev-user", email=f"dev@{tenant.name.lower()}.com", password_hash="", tenant_id=tenant.id)
            return AuthenticatedUser(user=user, tenant=tenant)

    # Default to first active tenant if in local development mode without auth headers
    if settings.DEBUG:
        tenant = db.query(Tenant).first()
        if tenant:
            user = db.query(User).filter(User.tenant_id == tenant.id).first()
            if not user:
                user = User(id="dev-user", email="dev@privis.ai", password_hash="", tenant_id=tenant.id)
            return AuthenticatedUser(user=user, tenant=tenant)

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing Authorization Bearer token.",
    )
