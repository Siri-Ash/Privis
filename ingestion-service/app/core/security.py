"""Security, hashing, and token utilities."""

from datetime import datetime, timezone, timedelta
import hashlib
import hmac
import secrets
from typing import Any, Dict, Optional
import jwt
from app.core.config import settings


def hash_api_key(raw_api_key: str) -> str:
    """Computes a SHA-256 HMAC hash of the raw API key using the configured salt."""
    return hmac.new(
        settings.API_KEY_SALT.encode("utf-8"),
        raw_api_key.strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_api_key(raw_api_key: str, hashed_key: str) -> bool:
    """Constant-time verification of an API key against its stored hash."""
    computed_hash = hash_api_key(raw_api_key)
    return hmac.compare_digest(computed_hash, hashed_key)


def generate_api_key(prefix: str = "privis_col_") -> str:
    """Generates a high-entropy cryptographically secure random API key."""
    random_hex = secrets.token_hex(24)
    return f"{prefix}{random_hex}"


# ============================================================================
# USER PASSWORD HASHING (PBKDF2-HMAC-SHA256)
# ============================================================================

def hash_password(raw_password: str) -> str:
    """Securely hashes a password using PBKDF2-HMAC-SHA256 with a unique random salt."""
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        raw_password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations=100000,
    ).hex()
    return f"{salt}${key}"


def verify_password(raw_password: str, stored_hash: str) -> bool:
    """Verifies a raw password against stored salt$hash in constant time."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 2:
            return False
        salt, expected_key = parts
        computed_key = hashlib.pbkdf2_hmac(
            "sha256",
            raw_password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations=100000,
        ).hex()
        return hmac.compare_digest(computed_key, expected_key)
    except Exception:
        return False


# ============================================================================
# JWT AUTHENTICATION TOKENS (FOR HUMAN USERS IN INSOMNIA)
# ============================================================================

def create_jwt_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Generates a signed JWT access token for a user."""
    to_encode = data.copy()
    now_utc = datetime.now(timezone.utc)
    if expires_delta:
        expire = now_utc + expires_delta
    else:
        expire = now_utc + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({"exp": expire, "iat": now_utc})
    return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_jwt_token(token: str) -> Optional[Dict[str, Any]]:
    """Decodes and validates a JWT token."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        return payload
    except jwt.PyJWTError:
        return None

