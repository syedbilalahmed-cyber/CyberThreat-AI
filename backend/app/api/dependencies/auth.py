"""Authentication dependencies and middleware supporting JWT cookies, Bearer JWTs, and User API Keys."""
import asyncio
from typing import Optional
from bson import ObjectId
from bson.errors import InvalidId
from fastapi import Request, Security, status
from fastapi.security import APIKeyHeader
import jwt
from pymongo.errors import PyMongoError

from app.core.config import settings
from app.core.errors import AppException
from app.core.security import decode_access_token
from app.db.mongodb import get_users_collection
from app.models.user import serialize_user
from app.schemas.auth import UserPublic
from app.services.api_key_service import API_KEY_PREFIX, lookup_api_key_owner

# Exposed in FastAPI OpenAPI / Swagger UI (/docs -> Authorize button)
api_key_header_scheme = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Per-user backend API key generated in Settings → API Keys (format: ctai_...)",
)


def _extract_api_key(request: Request, header_key: Optional[str] = None) -> Optional[str]:
    """Read a user API key from X-API-Key header or Authorization: Bearer ctai_..."""
    candidate = (header_key or request.headers.get("X-API-Key") or "").strip()
    if candidate:
        return candidate

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer_val = auth_header[7:].strip()
        if bearer_val.startswith(API_KEY_PREFIX):
            return bearer_val

    return None


def _extract_jwt_token(request: Request) -> Optional[str]:
    """Read JWT from HTTP-only session cookie first, then Authorization Bearer header."""
    cookie_token = request.cookies.get(settings.AUTH_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()
        if bearer_token and not bearer_token.startswith(API_KEY_PREFIX):
            return bearer_token

    return None


def _fetch_user_by_id(user_id: str) -> Optional[dict]:
    try:
        object_id = ObjectId(user_id)
    except (InvalidId, TypeError):
        return None
    users = get_users_collection()
    return users.find_one({"_id": object_id})


async def get_current_user(
    request: Request,
    x_api_key: Optional[str] = Security(api_key_header_scheme),
) -> UserPublic:
    """Protect a route via X-API-Key header, Bearer API key, HTTP-only JWT cookie, or Bearer JWT."""
    # 1. Check API key first (for scripts, integrations, curl, Postman, Swagger Authorize)
    raw_api_key = _extract_api_key(request, x_api_key)
    if raw_api_key:
        try:
            owner_id = await asyncio.to_thread(lookup_api_key_owner, raw_api_key)
        except AppException:
            raise
        except PyMongoError as exc:
            raise AppException(
                message="Unable to verify API key against the database.",
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                error_code="DATABASE_UNAVAILABLE",
            ) from exc

        if not owner_id:
            raise AppException(
                message="Invalid or revoked API key.",
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="INVALID_API_KEY",
            )

        user_doc = await asyncio.to_thread(_fetch_user_by_id, owner_id)
        if not user_doc:
            raise AppException(
                message="Account associated with this API key no longer exists.",
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="USER_NOT_FOUND",
            )
        request.state.auth_method = "api_key"
        return UserPublic(**serialize_user(user_doc))

    # 2. Fall back to HTTP-only JWT session cookie or Bearer JWT
    token = _extract_jwt_token(request)
    if not token:
        raise AppException(
            message="Authentication required. Provide a valid X-API-Key header or log in to continue.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="UNAUTHORIZED",
        )

    try:
        payload = decode_access_token(token)
    except jwt.ExpiredSignatureError as exc:
        raise AppException(
            message="Your session has expired. Please log in again.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="SESSION_EXPIRED",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise AppException(
            message="Invalid authentication session. Please log in again.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="INVALID_TOKEN",
        ) from exc

    user_id = str(payload["sub"])
    try:
        user_doc = await asyncio.to_thread(_fetch_user_by_id, user_id)
    except AppException:
        raise
    except PyMongoError as exc:
        raise AppException(
            message="Unable to verify session against the database.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_UNAVAILABLE",
        ) from exc

    if not user_doc:
        raise AppException(
            message="Account no longer exists. Please log in again.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="USER_NOT_FOUND",
        )

    request.state.auth_method = "jwt"
    return UserPublic(**serialize_user(user_doc))


async def get_optional_current_user(
    request: Request,
    x_api_key: Optional[str] = Security(api_key_header_scheme),
) -> Optional[UserPublic]:
    """Return the authenticated user if a valid API key or session exists, otherwise None."""
    try:
        return await get_current_user(request, x_api_key)
    except AppException:
        return None
