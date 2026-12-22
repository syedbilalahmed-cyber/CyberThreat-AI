"""Authentication API endpoints backed by MongoDB, bcrypt, and HTTP-only JWT cookies."""
import asyncio
from datetime import datetime, timezone
import logging
from bson import ObjectId
from fastapi import APIRouter, Depends, Request, Response, status
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.api.dependencies.auth import get_current_user
from app.core.errors import AppException
from app.core.security import (
    clear_auth_cookie,
    create_access_token,
    hash_password,
    set_auth_cookie,
    verify_password,
)
from app.db.mongodb import check_db_connection, get_users_collection
from app.models.user import build_user_document, compute_initials, serialize_user
from app.schemas.auth import (
    ApiKeyItem,
    AuthMessageResponse,
    AuthResponse,
    AuthStatusResponse,
    ChangePasswordRequest,
    CreateApiKeyRequest,
    CreateApiKeyResponse,
    LoginRequest,
    RegisterRequest,
    UpdateProfileRequest,
    UserPublic,
)
from app.services.api_key_service import (
    create_user_api_key,
    delete_all_user_api_keys,
    list_user_api_keys,
    revoke_user_api_key,
)
from app.services.scan_store import clear_user_scans

logger = logging.getLogger("cyberthreat.api.auth")

router = APIRouter(tags=["Authentication"])


def _register_user_sync(payload: RegisterRequest) -> dict:
    users = get_users_collection()
    if users.find_one({"email": payload.email}):
        raise AppException(
            message="An account with this email address already exists.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="EMAIL_EXISTS",
        )

    password_hash = hash_password(payload.password)
    user_doc = build_user_document(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=password_hash,
        organization=payload.organization or "CyberThreat Workspace",
    )

    try:
        insert_result = users.insert_one(user_doc)
    except DuplicateKeyError as exc:
        raise AppException(
            message="An account with this email address already exists.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="EMAIL_EXISTS",
        ) from exc

    user_doc["_id"] = insert_result.inserted_id
    return serialize_user(user_doc)


def _login_user_sync(payload: LoginRequest) -> dict:
    users = get_users_collection()
    user_doc = users.find_one({"email": payload.email})

    # Always return a generic message to avoid revealing which accounts exist
    if not user_doc or not verify_password(payload.password, str(user_doc.get("password_hash", ""))):
        raise AppException(
            message="Invalid email or password.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="INVALID_CREDENTIALS",
        )

    now = datetime.now(timezone.utc)
    users.update_one(
        {"_id": user_doc["_id"]},
        {"$set": {"last_login_at": now, "updated_at": now}},
    )
    user_doc["last_login_at"] = now
    user_doc["updated_at"] = now
    return serialize_user(user_doc)


@router.get(
    "/status",
    response_model=AuthStatusResponse,
    summary="Check MongoDB Authentication Status",
    description="Returns non-sensitive configuration and connectivity status for MongoDB.",
)
async def auth_status() -> AuthStatusResponse:
    status_data = await asyncio.to_thread(check_db_connection)
    return AuthStatusResponse(**status_data)


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a New User Account",
    description="Validates unique email, password strength, and confirmation, stores a bcrypt-hashed password in MongoDB, and starts an authenticated HTTP-only cookie session.",
)
async def register(payload: RegisterRequest, response: Response) -> AuthResponse:
    try:
        user_data = await asyncio.to_thread(_register_user_sync, payload)
    except AppException:
        raise
    except PyMongoError as exc:
        logger.error("MongoDB error during registration: %s", type(exc).__name__)
        raise AppException(
            message="Database error while creating account. Please try again.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_UNAVAILABLE",
        ) from exc

    token, max_age = create_access_token(
        user_id=user_data["id"],
        email=user_data["email"],
        remember_me=False,
    )
    set_auth_cookie(response, token, max_age=max_age, remember_me=False)
    logger.info("New user registered: id=%s", user_data["id"])

    return AuthResponse(
        success=True,
        message="Account created successfully.",
        user=UserPublic(**user_data),
    )


@router.post(
    "/login",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate Existing User",
    description="Verifies credentials against MongoDB using bcrypt and sets a secure HTTP-only JWT cookie.",
)
async def login(payload: LoginRequest, response: Response) -> AuthResponse:
    try:
        user_data = await asyncio.to_thread(_login_user_sync, payload)
    except AppException:
        raise
    except PyMongoError as exc:
        logger.error("MongoDB error during login: %s", type(exc).__name__)
        raise AppException(
            message="Database error while signing in. Please try again.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_UNAVAILABLE",
        ) from exc

    token, max_age = create_access_token(
        user_id=user_data["id"],
        email=user_data["email"],
        remember_me=payload.remember_me,
    )
    set_auth_cookie(response, token, max_age=max_age, remember_me=payload.remember_me)
    logger.info("User signed in: id=%s remember_me=%s", user_data["id"], payload.remember_me)

    return AuthResponse(
        success=True,
        message="Signed in successfully.",
        user=UserPublic(**user_data),
    )


@router.get(
    "/me",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Current Authenticated User",
    description="Protected endpoint returning the currently authenticated user profile from the HTTP-only JWT cookie or Bearer token.",
)
async def me(current_user: UserPublic = Depends(get_current_user)) -> AuthResponse:
    return AuthResponse(
        success=True,
        message="Authenticated session active.",
        user=current_user,
    )


@router.post(
    "/logout",
    response_model=AuthMessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Log Out Current User",
    description="Clears the HTTP-only authentication session cookie.",
)
async def logout(response: Response) -> AuthMessageResponse:
    clear_auth_cookie(response)
    return AuthMessageResponse(
        success=True,
        message="Signed out successfully.",
    )


def _update_profile_sync(user_id: str, payload: UpdateProfileRequest) -> dict:
    users = get_users_collection()
    now = datetime.now(timezone.utc)
    initials = compute_initials(payload.full_name)
    oid = ObjectId(user_id)
    users.update_one(
        {"_id": oid},
        {
            "$set": {
                "full_name": payload.full_name,
                "organization": payload.organization,
                "initials": initials,
                "updated_at": now,
            }
        },
    )
    updated = users.find_one({"_id": oid})
    if not updated:
        raise AppException("Account not found.", status.HTTP_404_NOT_FOUND, "USER_NOT_FOUND")
    return serialize_user(updated)


@router.put(
    "/profile",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Current User Profile",
)
async def update_profile(
    payload: UpdateProfileRequest,
    current_user: UserPublic = Depends(get_current_user),
) -> AuthResponse:
    user_data = await asyncio.to_thread(_update_profile_sync, current_user.id, payload)
    return AuthResponse(
        success=True,
        message="Profile updated successfully.",
        user=UserPublic(**user_data),
    )


def _change_password_sync(user_id: str, payload: ChangePasswordRequest) -> None:
    users = get_users_collection()
    oid = ObjectId(user_id)
    user_doc = users.find_one({"_id": oid})
    if not user_doc or not verify_password(payload.current_password, str(user_doc.get("password_hash", ""))):
        raise AppException(
            message="Current password is incorrect.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="INVALID_PASSWORD",
        )
    new_hash = hash_password(payload.new_password)
    users.update_one(
        {"_id": oid},
        {"$set": {"password_hash": new_hash, "updated_at": datetime.now(timezone.utc)}},
    )


@router.post(
    "/change-password",
    response_model=AuthMessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Change Current User Password",
)
async def change_password(
    payload: ChangePasswordRequest,
    current_user: UserPublic = Depends(get_current_user),
) -> AuthMessageResponse:
    await asyncio.to_thread(_change_password_sync, current_user.id, payload)
    return AuthMessageResponse(
        success=True,
        message="Password updated successfully.",
    )


def _delete_account_sync(user_id: str) -> None:
    clear_user_scans(user_id)
    delete_all_user_api_keys(user_id)
    users = get_users_collection()
    users.delete_one({"_id": ObjectId(user_id)})


@router.delete(
    "/account",
    response_model=AuthMessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Delete Current User Account and All Own Data",
)
async def delete_account(
    response: Response,
    current_user: UserPublic = Depends(get_current_user),
) -> AuthMessageResponse:
    await asyncio.to_thread(_delete_account_sync, current_user.id)
    clear_auth_cookie(response)
    return AuthMessageResponse(
        success=True,
        message="Account and all associated scan data deleted.",
    )


@router.get(
    "/verify-key",
    status_code=status.HTTP_200_OK,
    summary="Verify API Key or Active Session",
    description="Use X-API-Key: ctai_... to verify your backend API key.",
)
async def verify_api_key(
    request: Request,
    current_user: UserPublic = Depends(get_current_user),
) -> dict:
    return {
        "valid": True,
        "auth_method": getattr(request.state, "auth_method", "jwt"),
        "user": current_user.model_dump(),
    }


@router.get(
    "/api-keys",
    response_model=list[ApiKeyItem],
    status_code=status.HTTP_200_OK,
    summary="List Active API Keys for Current User",
)
async def list_api_keys(
    current_user: UserPublic = Depends(get_current_user),
) -> list[ApiKeyItem]:
    items = await asyncio.to_thread(list_user_api_keys, current_user.id)
    return [ApiKeyItem(**item) for item in items]


@router.post(
    "/api-keys",
    response_model=CreateApiKeyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a New Backend API Key",
    description="Creates a unique ctai_... API key bound to your account. The raw key is returned ONCE.",
)
async def create_api_key(
    payload: CreateApiKeyRequest,
    current_user: UserPublic = Depends(get_current_user),
) -> CreateApiKeyResponse:
    created = await asyncio.to_thread(create_user_api_key, current_user.id, payload.name)
    return CreateApiKeyResponse(**created)


@router.delete(
    "/api-keys/{key_id}",
    response_model=AuthMessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke an API Key (Owner Only)",
)
async def revoke_api_key(
    key_id: str,
    current_user: UserPublic = Depends(get_current_user),
) -> AuthMessageResponse:
    deleted = await asyncio.to_thread(revoke_user_api_key, current_user.id, key_id)
    if not deleted:
        raise AppException(
            message="API key not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="API_KEY_NOT_FOUND",
        )
    return AuthMessageResponse(
        success=True,
        message="API key revoked successfully.",
    )

