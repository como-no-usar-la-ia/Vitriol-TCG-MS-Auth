"""Auth API routes — 13 endpoints de autenticación.

Registro, login, refresh, logout, password, email verify, perfil, devices.
El endpoint /stats NO está aquí — queda en el BFF porque llama a LibraryServiceClient.
"""

import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

import structlog
from fastapi import APIRouter, HTTPException, Request, status
from mtcg_common.db.models import TokenType as OTTokenType

from auth_service.api.dependencies import (
    AuditServiceDep,
    AuthCurrentUser,
    AuthOutboxDep,
    AuthRateLimiterDep,
    AuthRepoDep,
    AuthServiceDep,
    DbSession,
)
from auth_service.api.schemas import (
    ChangePasswordRequest,
    DeviceResponse,
    ErrorResponse,
    ForgotPasswordRequest,
    LoginRequest,
    RefreshTokenRequest,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    TokenResponse,
    UpdateProfileRequest,
    UserResponse,
    VerifyEmailRequest,
)
from auth_service.config import get_settings
from auth_service.security.jwt import JWTService, get_jwt_service
from auth_service.security.password import PasswordService
from auth_service.security.trusted_ip import get_trusted_client_ip
from auth_service.services.auth_service import (
    InvalidCredentialsError,
    InvalidTokenError,
    UserAlreadyExistsError,
    UserInactiveError,
)
from auth_service.services.email_service import get_email_service
from auth_service.services.events import build_user_updated_event

logger = structlog.get_logger()
router = APIRouter()


# ── Helpers ──────────────────────────────────────────────────────────


def _resolve_client_ip(request: Request) -> str:
    """Extraer IP real del request con X-Forwarded-For."""
    settings = get_settings()
    return get_trusted_client_ip(
        direct_ip=request.client.host if request.client else "unknown",
        forwarded_for=request.headers.get("X-Forwarded-For"),
        real_ip=request.headers.get("X-Real-IP"),
        trusted_cidrs=settings.trusted_proxy_cidrs,
    )


def _get_request_context(request: Request) -> dict:
    """Extraer contexto del request para audit/tracing."""
    return {
        "ip_address": _resolve_client_ip(request),
        "user_agent": request.headers.get("user-agent"),
        "request_id": getattr(request.state, "request_id", None),
        "correlation_id": getattr(request.state, "correlation_id", None),
    }


# ── Endpoints ────────────────────────────────────────────────────────


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"model": ErrorResponse, "description": "User already exists or invalid data"},
        429: {"model": ErrorResponse, "description": "Too many requests"},
    },
    tags=["Authentication"],
)
async def register(
    request_data: RegisterRequest,
    request: Request,
    auth_service: AuthServiceDep,
    repo: AuthRepoDep,
    db_session: DbSession,
    rate_limiter: AuthRateLimiterDep,
) -> UserResponse:
    """Registrar un nuevo usuario."""
    is_allowed, error_msg = rate_limiter.check_rate_limit(request, email=request_data.email)
    if not is_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"error": error_msg, "code": "rate_limit_exceeded"},
        )

    try:
        user = await auth_service.register_user(
            email=request_data.email,
            password=request_data.password,
            full_name=request_data.full_name,
        )
        rate_limiter.record_attempt(request, email=request_data.email, success=True)

        # Crear token de verificación de email
        settings = get_settings()
        token = secrets.token_urlsafe(32)
        token_hash = JWTService.hash_token(token)
        expires_at = datetime.now(UTC) + timedelta(
            hours=settings.email_verification_token_expire_hours
        )
        await repo.create_one_time_token(
            user_id=user.id,
            token_hash=token_hash,
            token_type=OTTokenType.EMAIL_VERIFICATION,
            expires_at=expires_at,
        )
        await repo.session.commit()

        # Enviar email (fire-and-forget)
        try:
            await get_email_service(settings).send_email_verification(
                to_email=user.email, token=token
            )
        except Exception:
            logger.warning("Error enviando email de verificación", to_email=user.email, exc_info=True)

        return UserResponse.model_validate(user)

    except UserAlreadyExistsError:
        rate_limiter.record_attempt(request, email=request_data.email, success=False)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": "Registration failed", "code": "registration_failed"},
        ) from None
    except Exception:
        rate_limiter.record_attempt(request, email=request_data.email, success=False)
        raise


@router.post(
    "/login",
    response_model=TokenResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid credentials"},
        429: {"model": ErrorResponse, "description": "Too many requests"},
    },
    tags=["Authentication"],
)
async def login(
    request_data: LoginRequest,
    request: Request,
    auth_service: AuthServiceDep,
    audit_service: AuditServiceDep,
    rate_limiter: AuthRateLimiterDep,
) -> dict:
    """Autenticar usuario y retornar tokens."""
    is_allowed, error_msg = rate_limiter.check_rate_limit(request, email=request_data.email)
    if not is_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"error": error_msg, "code": "rate_limit_exceeded"},
        )

    ctx = _get_request_context(request)

    try:
        token_pair = await auth_service.authenticate_user(
            email=request_data.email,
            password=request_data.password,
            device_info=ctx["user_agent"],
            ip_address=ctx["ip_address"],
            user_agent=ctx["user_agent"],
            request_id=ctx["request_id"],
        )

        # Audit log
        jwt_svc = get_jwt_service()
        payload = jwt_svc.decode_token(token_pair.access_token)
        await audit_service.log_auth_event(
            event_type="login_success",
            tenant_id=str(payload.tenant_id),
            user_id=payload.sub,
            success=True,
            **ctx,
        )

        rate_limiter.record_attempt(request, email=request_data.email, success=True)
        return token_pair.model_dump()

    except (InvalidCredentialsError, UserInactiveError) as e:
        await audit_service.log_auth_event(
            event_type="login_failed",
            tenant_id="default",
            user_id=None,
            success=False,
            error_message=e.message,
            email=request_data.email,
            **ctx,
        )
        rate_limiter.record_attempt(request, email=request_data.email, success=False)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": e.message, "code": e.code},
        ) from e


@router.post(
    "/refresh",
    response_model=TokenResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired refresh token"},
    },
    tags=["Authentication"],
)
async def refresh(
    request_data: RefreshTokenRequest,
    request: Request,
    auth_service: AuthServiceDep,
    audit_service: AuditServiceDep,
) -> dict:
    """Renovar access token con rotación de refresh token."""
    ctx = _get_request_context(request)

    try:
        token_pair = await auth_service.refresh_token(
            refresh_token=request_data.refresh_token,
            ip_address=ctx["ip_address"],
            user_agent=ctx["user_agent"],
            request_id=ctx["request_id"],
        )

        jwt_svc = get_jwt_service()
        payload = jwt_svc.decode_token(token_pair.access_token)
        await audit_service.log_auth_event(
            event_type="token_refresh_success",
            tenant_id=str(payload.tenant_id),
            user_id=payload.sub,
            success=True,
            **ctx,
        )

        return token_pair.model_dump()

    except (InvalidTokenError, UserInactiveError) as e:
        await audit_service.log_auth_event(
            event_type="token_refresh_failed",
            tenant_id="default",
            user_id=None,
            success=False,
            error_message=e.message,
            **ctx,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": e.message, "code": e.code},
        ) from e


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid refresh token"},
    },
    tags=["Authentication"],
)
async def logout(
    request_data: RefreshTokenRequest,
    request: Request,
    auth_service: AuthServiceDep,
    audit_service: AuditServiceDep,
) -> None:
    """Revocar un refresh token (logout)."""
    ctx = _get_request_context(request)

    # Extraer info del token antes de revocar
    jwt_svc = get_jwt_service()
    try:
        token_payload = jwt_svc.decode_token(request_data.refresh_token)
        tenant_id = str(token_payload.tenant_id)
        user_id = token_payload.sub
    except Exception:
        tenant_id = "default"
        user_id = None

    await auth_service.revoke_token(
        refresh_token=request_data.refresh_token,
        ip_address=ctx["ip_address"],
        user_agent=ctx["user_agent"],
        request_id=ctx["request_id"],
    )

    await audit_service.log_auth_event(
        event_type="logout",
        tenant_id=tenant_id,
        user_id=user_id,
        success=True,
        **ctx,
    )


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        400: {"model": ErrorResponse, "description": "Invalid current password"},
    },
    tags=["Authentication"],
)
async def change_password(
    request_data: ChangePasswordRequest,
    request: Request,
    user: AuthCurrentUser,
    auth_service: AuthServiceDep,
    repo: AuthRepoDep,
) -> None:
    """Cambiar contraseña del usuario autenticado."""
    ip_address = _resolve_client_ip(request)
    user_agent = request.headers.get("user-agent")

    # Buscar user por public user_id para obtener el internal id
    db_user = await repo.get_user_by_public_id(UUID(user.user_id))
    if not db_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "User not found", "code": "user_not_found"},
        )

    try:
        await auth_service.change_password(
            user_id=db_user.id,
            current_password=request_data.current_password,
            new_password=request_data.new_password,
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=getattr(request.state, "request_id", None),
        )
    except InvalidCredentialsError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": e.message, "code": e.code},
        ) from e


@router.get(
    "/me",
    response_model=UserResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
    },
    tags=["Authentication"],
)
async def get_me(
    user: AuthCurrentUser,
    repo: AuthRepoDep,
) -> UserResponse:
    """Obtener perfil del usuario autenticado."""
    db_user = await repo.get_user_by_public_id(UUID(user.user_id))
    if not db_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "User not found", "code": "user_not_found"},
        )
    return UserResponse.model_validate(db_user)


@router.put(
    "/profile",
    response_model=UserResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "User not found"},
    },
    tags=["Authentication"],
)
async def update_profile(
    request_data: UpdateProfileRequest,
    user: AuthCurrentUser,
    repo: AuthRepoDep,
    outbox: AuthOutboxDep,
    db_session: DbSession,
) -> UserResponse:
    """Actualizar perfil (full_name, avatar_id)."""
    # El middleware da public user_id, el repo necesita internal ID
    db_user = await repo.get_user_by_public_id(UUID(user.user_id))
    if not db_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "User not found", "code": "user_not_found"},
        )

    updated = await repo.update_user_profile(
        user_id=db_user.id,
        full_name=request_data.full_name,
        avatar_id=request_data.avatar_id,
    )
    await outbox.insert(
        build_user_updated_event(
            user_id=updated.id,
            full_name=updated.full_name,
            avatar_id=updated.avatar_id,
            created=False,
        )
    )
    await db_session.commit()
    return UserResponse.model_validate(updated)


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Authentication"],
)
async def forgot_password(
    request: Request,
    request_data: ForgotPasswordRequest,
    repo: AuthRepoDep,
    db_session: DbSession,
    rate_limiter: AuthRateLimiterDep,
) -> dict:
    """Solicitar reset de contraseña. Siempre 202 para no revelar si el email existe."""
    is_allowed, error_msg = rate_limiter.check_rate_limit(request, email=request_data.email)
    if not is_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"error": error_msg, "code": "rate_limit_exceeded"},
        )

    user = await repo.get_active_user_by_email(request_data.email)

    if user:
        settings = get_settings()
        # Limpiar tokens expirados del usuario
        await repo.delete_expired_one_time_tokens(
            user_id=user.id, token_type=OTTokenType.PASSWORD_RESET
        )
        token = secrets.token_urlsafe(32)
        token_hash = JWTService.hash_token(token)
        expires_at = datetime.now(UTC) + timedelta(
            minutes=settings.password_reset_token_expire_minutes
        )
        await repo.create_one_time_token(
            user_id=user.id,
            token_hash=token_hash,
            token_type=OTTokenType.PASSWORD_RESET,
            expires_at=expires_at,
        )
        await db_session.commit()

        email_svc = get_email_service(settings)
        try:
            await email_svc.send_password_reset(to_email=user.email, token=token)
        except Exception:
            logger.warning("Error enviando email de reset", to_email=user.email, exc_info=True)

    rate_limiter.record_attempt(request, email=request_data.email, success=False)
    return {"message": "Si el email existe, recibirás un link para restablecer tu contraseña."}


@router.post(
    "/reset-password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"model": ErrorResponse, "description": "Token inválido o expirado"},
    },
    tags=["Authentication"],
)
async def reset_password(
    request_data: ResetPasswordRequest,
    repo: AuthRepoDep,
    db_session: DbSession,
) -> None:
    """Restablecer contraseña con token válido."""
    token_hash = JWTService.hash_token(request_data.token)

    ott = await repo.find_valid_one_time_token(
        token_hash=token_hash,
        token_type=OTTokenType.PASSWORD_RESET,
    )
    if not ott:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Token inválido o expirado", "code": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__"},
        )

    user = await repo.get_user_by_internal_id(ott.user_id)
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Token inválido o expirado", "code": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__"},
        )

    new_hash = PasswordService().hash(request_data.new_password)
    await repo.update_user_password(user.id, new_hash)
    await repo.mark_one_time_token_used(ott)
    await db_session.commit()


@router.post(
    "/verify-email",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"model": ErrorResponse, "description": "Token inválido o expirado"},
    },
    tags=["Authentication"],
)
async def verify_email(
    request_data: VerifyEmailRequest,
    repo: AuthRepoDep,
    db_session: DbSession,
) -> None:
    """Verificar email del usuario con token."""
    token_hash = JWTService.hash_token(request_data.token)

    ott = await repo.find_valid_one_time_token(
        token_hash=token_hash,
        token_type=OTTokenType.EMAIL_VERIFICATION,
    )
    if not ott:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Token inválido o expirado", "code": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__"},
        )

    user = await repo.get_user_by_internal_id(ott.user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Token inválido o expirado", "code": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__"},
        )

    await repo.verify_user_email(user.id)
    await repo.mark_one_time_token_used(ott)
    await db_session.commit()


@router.post(
    "/resend-verification",
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Authentication"],
)
async def resend_verification(
    request: Request,
    request_data: ResendVerificationRequest,
    repo: AuthRepoDep,
    db_session: DbSession,
    rate_limiter: AuthRateLimiterDep,
) -> dict:
    """Reenviar email de verificación. Siempre 202."""
    is_allowed, error_msg = rate_limiter.check_rate_limit(request, email=request_data.email)
    if not is_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"error": error_msg, "code": "rate_limit_exceeded"},
        )

    user = await repo.get_unverified_user_by_email(request_data.email)

    if user:
        settings = get_settings()
        await repo.delete_expired_one_time_tokens(
            user_id=user.id, token_type=OTTokenType.EMAIL_VERIFICATION
        )
        token = secrets.token_urlsafe(32)
        token_hash = JWTService.hash_token(token)
        expires_at = datetime.now(UTC) + timedelta(
            hours=settings.email_verification_token_expire_hours
        )
        await repo.create_one_time_token(
            user_id=user.id,
            token_hash=token_hash,
            token_type=OTTokenType.EMAIL_VERIFICATION,
            expires_at=expires_at,
        )
        await db_session.commit()

        email_svc = get_email_service(settings)
        try:
            await email_svc.send_email_verification(to_email=user.email, token=token)
        except Exception:
            logger.warning("Error reenviando verificación", to_email=user.email, exc_info=True)

    rate_limiter.record_attempt(request, email=request_data.email, success=False)
    return {"message": "Si el email existe y no está verificado, recibirás un nuevo link."}


@router.get(
    "/devices",
    response_model=list[DeviceResponse],
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
    },
    tags=["Authentication"],
)
async def list_devices(
    user: AuthCurrentUser,
    repo: AuthRepoDep,
) -> list[DeviceResponse]:
    """Listar sesiones activas del usuario autenticado."""
    db_user = await repo.get_user_by_public_id(UUID(user.user_id))
    if not db_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "User not found", "code": "user_not_found"},
        )

    sessions = await repo.get_user_active_sessions(db_user.id)
    return [DeviceResponse.model_validate(s) for s in sessions]


@router.delete(
    "/devices/{device_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Session not found"},
    },
    tags=["Authentication"],
)
async def revoke_device(
    device_id: UUID,
    user: AuthCurrentUser,
    repo: AuthRepoDep,
    db_session: DbSession,
) -> None:
    """Revocar una sesión específica por ID."""
    db_user = await repo.get_user_by_public_id(UUID(user.user_id))
    if not db_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "Session not found", "code": "session_not_found"},
        )

    token = await repo.find_user_device(db_user.id, device_id)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "Session not found", "code": "session_not_found"},
        )

    await repo.revoke_refresh_token(token)
    await db_session.commit()

