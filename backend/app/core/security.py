"""Security utilities for bcrypt password hashing, JWT tokens, and auth cookies."""
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Dict, List, Tuple
import bcrypt
from fastapi import Response
import jwt

from app.core.config import settings

SPECIAL_CHAR_PATTERN = re.compile(r"[^A-Za-z0-9\s]")


def validate_password_strength(password: str) -> List[str]:
    """Validate password complexity and return a list of unmet requirement messages."""
    errors: List[str] = []
    if len(password) < 8:
        errors.append("at least 8 characters")
    if len(password.encode("utf-8")) > 72:
        errors.append("no more than 72 bytes")
    if not re.search(r"[A-Z]", password):
        errors.append("one uppercase letter")
    if not re.search(r"[a-z]", password):
        errors.append("one lowercase letter")
    if not re.search(r"\d", password):
        errors.append("one number")
    if not SPECIAL_CHAR_PATTERN.search(password):
        errors.append("one special character")
    return errors


def hash_password(password: str) -> str:
    """Hash a plaintext password securely with bcrypt (12 salt rounds)."""
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def create_access_token(
    *,
    user_id: str,
    email: str,
    remember_me: bool = False,
) -> Tuple[str, int]:
    """Create a signed JWT access token and return (token, max_age_seconds)."""
    now = datetime.now(timezone.utc)
    if remember_me:
        lifetime = timedelta(days=max(1, settings.JWT_REMEMBER_DAYS))
    else:
        lifetime = timedelta(hours=max(1, settings.JWT_EXPIRE_HOURS))

    expires_at = now + lifetime
    payload: Dict[str, Any] = {
        "sub": user_id,
        "email": email.strip().lower(),
        "type": "access",
        "remember": remember_me,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.effective_jwt_secret,
        algorithm=settings.JWT_ALGORITHM,
    )
    return token, int(lifetime.total_seconds())


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and validate a signed JWT access token."""
    payload = jwt.decode(
        token,
        settings.effective_jwt_secret,
        algorithms=[settings.JWT_ALGORITHM],
    )
    if payload.get("type") != "access" or not payload.get("sub"):
        raise jwt.InvalidTokenError("Invalid access token claims.")
    return payload


def set_auth_cookie(
    response: Response,
    token: str,
    *,
    max_age: int,
    remember_me: bool = False,
) -> None:
    """Attach a secure HTTP-only authentication cookie to the response."""
    cookie_kwargs: Dict[str, Any] = {
        "key": settings.AUTH_COOKIE_NAME,
        "value": token,
        "httponly": True,
        "secure": settings.AUTH_COOKIE_SECURE,
        "samesite": settings.AUTH_COOKIE_SAMESITE,
        "path": "/",
    }
    # Persist across browser restarts when "Remember Me" is selected
    if remember_me:
        cookie_kwargs["max_age"] = max_age
    response.set_cookie(**cookie_kwargs)


def clear_auth_cookie(response: Response) -> None:
    """Remove the authentication session cookie from the client."""
    response.delete_cookie(
        key=settings.AUTH_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite=settings.AUTH_COOKIE_SAMESITE,
    )

