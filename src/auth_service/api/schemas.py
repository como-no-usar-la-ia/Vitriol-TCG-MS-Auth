"""Pydantic schemas para los endpoints de autenticación.

Request/response models para el Auth Service. Mismos schemas que el BFF
con ajustes menores en imports.
"""

from datetime import datetime
from uuid import UUID

from mtcg_common.security.password_strength import (
    get_error_message,
)
from mtcg_common.security.password_strength import (
    validate_password as validate_password_strength,
)
from pydantic import BaseModel, EmailStr, Field, ValidationInfo, field_validator

# ── Password validation helpers ──────────────────────────────────────


def _validate_password_strength(v: str, email: str | None = None) -> str:
    """Validar fuerza de contraseña con mensajes de error."""
    is_valid, errors = validate_password_strength(v, email=email)
    if not is_valid:
        error_msgs = [get_error_message(e) for e in errors]
        raise ValueError(f"Password validation failed: {'; '.join(error_msgs)}")
    return v


# ── Request schemas ──────────────────────────────────────────────────


class RegisterRequest(BaseModel):
    """Request schema for user registration."""

    email: EmailStr
    password: str = Field(..., min_length=8, max_length=100)
    full_name: str | None = Field(None, max_length=255)

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str, info: ValidationInfo) -> str:
        email = None
        if isinstance(info.data, dict):
            email = info.data.get("email")
        return _validate_password_strength(v, email=email)


class LoginRequest(BaseModel):
    """Request schema for user login."""

    email: EmailStr
    password: str


class RefreshTokenRequest(BaseModel):
    """Request schema for token refresh."""

    refresh_token: str


class ChangePasswordRequest(BaseModel):
    """Request schema for password change."""

    current_password: str
    new_password: str = Field(..., min_length=8, max_length=100)

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password_strength(v)


class ForgotPasswordRequest(BaseModel):
    """Request para solicitar reset de contraseña."""

    email: EmailStr


class ResetPasswordRequest(BaseModel):
    """Request para confirmar reset de contraseña con token."""

    token: str
    new_password: str = Field(..., min_length=8, max_length=100)

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password_strength(v)


class VerifyEmailRequest(BaseModel):
    """Request para verificar email con token."""

    token: str


class ResendVerificationRequest(BaseModel):
    """Request para reenviar email de verificación."""

    email: EmailStr


_VALID_AVATAR_IDS = frozenset({"mercury", "sulfur", "fire", "night", "alembic", "air"})


class UpdateProfileRequest(BaseModel):
    """Request schema for updating user profile."""

    full_name: str | None = Field(None, max_length=255)
    avatar_id: str | None = Field(None)

    @field_validator("avatar_id")
    @classmethod
    def validate_avatar_id(cls, v: str | None) -> str | None:
        if v is not None and v not in _VALID_AVATAR_IDS:
            raise ValueError(f"Avatar inválido. Opciones: {sorted(_VALID_AVATAR_IDS)}")
        return v


# ── Response schemas ─────────────────────────────────────────────────


class TokenResponse(BaseModel):
    """Response schema for token endpoints."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    """Response schema for user data."""

    id: UUID  # Internal database ID
    user_id: UUID  # Public user ID
    tenant_id: UUID
    email: str
    full_name: str | None
    role: str
    avatar_id: str
    is_active: bool
    is_verified: bool
    created_at: datetime
    last_login_at: datetime | None

    model_config = {"from_attributes": True}


class DeviceResponse(BaseModel):
    """Response schema for an active session/device."""

    id: UUID
    device_info: str | None
    last_used_at: datetime | None
    last_used_ip: str | None
    last_used_user_agent: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ErrorResponse(BaseModel):
    """Response schema for errors."""

    error: str
    code: str
    details: str | None = None
