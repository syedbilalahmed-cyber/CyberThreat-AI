"""Pydantic schemas for MongoDB authentication endpoints."""
from typing import Optional
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

from app.core.security import validate_password_strength


class RegisterRequest(BaseModel):
    """Request payload for registering a new user account."""

    full_name: str = Field(..., min_length=2, max_length=100, description="User's full name")
    email: EmailStr = Field(..., description="Unique user email address")
    password: str = Field(..., min_length=8, max_length=72, description="Account password")
    confirm_password: str = Field(..., min_length=8, max_length=72, description="Password confirmation")
    organization: Optional[str] = Field(
        default="CyberThreat Workspace",
        max_length=100,
        description="Optional organization or workspace name",
    )

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, value: str) -> str:
        unmet = validate_password_strength(value)
        if unmet:
            raise ValueError(f"Password must include {', '.join(unmet)}.")
        return value

    @model_validator(mode="after")
    def check_passwords_match(self) -> "RegisterRequest":
        if self.password != self.confirm_password:
            raise ValueError("Password and confirm password do not match.")
        return self


class LoginRequest(BaseModel):
    """Request payload for user sign-in."""

    email: EmailStr = Field(..., description="Registered email address")
    password: str = Field(..., min_length=1, max_length=72, description="Account password")
    remember_me: bool = Field(
        default=False,
        description="Keep the authenticated session persistent across browser restarts",
    )

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserPublic(BaseModel):
    """Publicly safe user profile returned to authenticated clients."""

    id: str
    full_name: str
    email: str
    initials: str
    organization: str
    role: str
    created_at: Optional[str] = None
    last_login_at: Optional[str] = None


class AuthResponse(BaseModel):
    """Standard authentication response containing the authenticated user."""

    success: bool = True
    message: str
    user: UserPublic


class AuthMessageResponse(BaseModel):
    """Simple confirmation message response."""

    success: bool = True
    message: str


class AuthStatusResponse(BaseModel):
    """Non-sensitive MongoDB authentication readiness status."""

    configured: bool
    connected: bool
    message: str


class UpdateProfileRequest(BaseModel):
    """Payload for updating the authenticated user's profile."""

    full_name: str = Field(..., min_length=2, max_length=100)
    organization: str = Field(default="CyberThreat Workspace", max_length=100)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("organization")
    @classmethod
    def clean_org(cls, value: str) -> str:
        return value.strip() or "CyberThreat Workspace"


class ChangePasswordRequest(BaseModel):
    """Payload for changing the authenticated user's password."""

    current_password: str = Field(..., min_length=1, max_length=72)
    new_password: str = Field(..., min_length=8, max_length=72)
    confirm_password: str = Field(..., min_length=8, max_length=72)

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str) -> str:
        unmet = validate_password_strength(value)
        if unmet:
            raise ValueError(f"New password must include {', '.join(unmet)}.")
        return value

    @model_validator(mode="after")
    def check_match(self) -> "ChangePasswordRequest":
        if self.new_password != self.confirm_password:
            raise ValueError("New password and confirm password do not match.")
        return self


class CreateApiKeyRequest(BaseModel):
    """Payload for creating a new user-scoped backend API key."""

    name: str = Field(..., min_length=2, max_length=60, description="Friendly label for this API key")

    @field_validator("name")
    @classmethod
    def clean_key_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 2:
            raise ValueError("API key name must be at least 2 characters long.")
        return cleaned


class ApiKeyItem(BaseModel):
    """Safe API key metadata (never contains raw key or hash)."""

    id: str
    name: str
    key_prefix: str
    is_active: bool = True
    created_at: Optional[str] = None
    last_used_at: Optional[str] = None


class CreateApiKeyResponse(ApiKeyItem):
    """Returned ONCE when a new API key is created."""

    api_key: str
    message: str = "API key created. Copy it now — it will not be shown again."

