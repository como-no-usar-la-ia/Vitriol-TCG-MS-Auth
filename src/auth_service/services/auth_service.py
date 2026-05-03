"""Authentication service — lógica de negocio para Auth Service.

Handles user registration, login, token management, password changes,
y delegación de queries al AuthRepository.
"""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import structlog
from mtcg_common.db.models import AuthUser, Tenant
from sqlalchemy.exc import IntegrityError

from auth_service.config import get_settings
from auth_service.db.outbox import AuthOutboxRepository
from auth_service.db.repository import AuthRepository
from auth_service.security.jwt import TokenPair, get_jwt_service
from auth_service.security.password import PasswordService
from auth_service.services.events import build_user_updated_event

logger = structlog.get_logger()


class AuthError(Exception):
    """Base exception for authentication errors."""

    def __init__(self, message: str, code: str = "auth_error") -> None:
        self.message = message
        self.code = code
        super().__init__(message)


class UserAlreadyExistsError(AuthError):
    """Raised when attempting to register a user that already exists."""

    def __init__(self, email: str) -> None:
        super().__init__(
            message=f"User with email {email} already exists",
            code="user_already_exists",
        )


class InvalidCredentialsError(AuthError):
    """Raised when login credentials are invalid."""

    def __init__(self) -> None:
        super().__init__(
            message="Invalid email or password",
            code="invalid_credentials",
        )


class InvalidTokenError(AuthError):
    """Raised when a token is invalid or expired."""

    def __init__(self, message: str = "Invalid or expired token") -> None:
        super().__init__(message=message, code="__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__")


class UserInactiveError(AuthError):
    """Raised when attempting to authenticate an inactive user."""

    def __init__(self) -> None:
        super().__init__(
            message="User account is inactive",
            code="user_inactive",
        )


class TokenRevokedError(AuthError):
    """Raised when attempting to use a revoked refresh token."""

    def __init__(self) -> None:
        super().__init__(
            message="Refresh token has been revoked",
            code="token_revoked",
        )


class AuditEvent:
    """Constantes de tipos de evento para audit logging."""

    REGISTER = "register"
    LOGIN = "login"
    LOGOUT = "logout"
    REFRESH = "refresh"
    PASSWORD_CHANGE = "password_change"
    __REDACTADO_PASSWORD_CHANGE__ = "__REDACTADO_PASSWORD_CHANGE__"
    PASSWORD_RESET = "password_reset"
    EMAIL_VERIFY = "email_verify"


class AuthService:
    """Service for authentication operations.

    Delega todas las queries al AuthRepository y maneja la lógica de negocio:
    registro, login, refresh, logout, cambio de password, audit logging.
    """

    def __init__(
        self,
        repo: AuthRepository,
        outbox: AuthOutboxRepository,
    ) -> None:
        self._repo = repo
        self._outbox = outbox
        self._jwt = get_jwt_service()
        self._password = PasswordService()
        self._settings = get_settings()

    async def register_user(
        self,
        email: str,
        password: str,
        full_name: str | None = None,
        role: str = "user",
        metadata: dict[str, Any] | None = None,
    ) -> AuthUser:
        """Registrar un nuevo usuario con tenant auto-provisionado.

        Args:
            email: Email del usuario
            password: Password en texto plano
            full_name: Nombre completo (opcional)
            role: Rol del usuario (default: "user")
            metadata: Metadata adicional para audit log

        Returns:
            AuthUser creado (sin password_hash)

        Raises:
            UserAlreadyExistsError: Si el email ya está registrado
        """
        password_hash = self._password.hash(password)
        tenant_id = uuid4()

        tenant_code = f"auto-{str(tenant_id)[:8]}"
        tenant = Tenant(
            id=tenant_id,
            code=tenant_code,
            name=f"Tenant for {email}",
            is_active=True,
            settings={},
        )
        await self._repo.create_tenant(tenant)

        user = AuthUser(
            email=email,
            password_hash=password_hash,
            full_name=full_name,
            role=role,
            tenant_id=tenant_id,
        )

        try:
            # Necesitamos acceder a la sesión para hacer add + flush
            # El repo maneja la persistencia
            self._repo.session.add(user)
            await self._repo.session.flush()

            await self._repo.log_audit(
                user_id=user.id,
                tenant_id=user.tenant_id,
                event_type=AuditEvent.REGISTER,
                event_status="success",
                metadata=metadata or {},
            )

            await self._outbox.insert(
                build_user_updated_event(
                    user_id=user.id,
                    full_name=user.full_name,
                    avatar_id=user.avatar_id,
                    created=True,
                )
            )

            await self._repo.session.commit()
            await self._repo.session.refresh(user)

            self._repo.session.expunge(user)
            user.password_hash = ""  # type: ignore[assignment]

            return user

        except IntegrityError as e:
            await self._repo.session.rollback()
            if "email" in str(e.orig):
                raise UserAlreadyExistsError(email) from e
            raise AuthError("Failed to create user") from e

    async def authenticate_user(
        self,
        email: str,
        password: str,
        device_info: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        request_id: str | None = None,
    ) -> TokenPair:
        """Autenticar usuario y crear token pair.

        Raises:
            InvalidCredentialsError: Si las credenciales son inválidas
            UserInactiveError: Si el usuario está inactivo
        """
        user = await self._repo.get_user_by_email(email)

        if not user or not self._password.verify(password, user.password_hash):
            if user:
                await self._repo.log_audit(
                    user_id=user.id,
                    tenant_id=user.tenant_id,
                    event_type=AuditEvent.__REDACTADO_PASSWORD_CHANGE__,
                    event_status="failure",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    request_id=request_id,
                )
            raise InvalidCredentialsError()

        if not user.is_active:
            raise UserInactiveError()

        user.last_login_at = datetime.now(UTC)

        token_pair = self._jwt.create_token_pair(
            user_id=user.user_id,
            tenant_id=user.tenant_id,
            email=user.email,
            role=user.role,
        )

        # Revocar sesiones previas del mismo dispositivo
        if user_agent:
            await self._repo.revoke_same_device_sessions(user.id, user_agent)

        await self.create_refresh_token(
            user_id=user.id,
            tenant_id=user.tenant_id,
            refresh_token=token_pair.refresh_token,
            device_info=device_info,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        await self._repo.log_audit(
            user_id=user.id,
            tenant_id=user.tenant_id,
            event_type=AuditEvent.LOGIN,
            event_status="success",
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )

        await self._repo.session.commit()

        return token_pair

    async def refresh_token(
        self,
        refresh_token: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        request_id: str | None = None,
    ) -> TokenPair:
        """Renovar token pair con rotación de refresh token.

        Raises:
            InvalidTokenError: Si el token es inválido o expirado
            UserInactiveError: Si el usuario está inactivo
        """
        try:
            self._jwt.validate_refresh_token(refresh_token)
        except Exception as e:
            raise InvalidTokenError(str(e)) from e

        token_hash = self._jwt.hash_token(refresh_token)
        result = await self._repo.find_active_refresh_token_by_hash(token_hash)

        if not result:
            raise InvalidTokenError("Refresh token not found")

        stored_token, user = result

        if stored_token.expires_at < datetime.now(UTC):
            raise InvalidTokenError("Refresh token has expired")

        if not user.is_active:
            raise UserInactiveError()

        new_token_pair = self._jwt.create_token_pair(
            user_id=user.user_id,
            tenant_id=user.tenant_id,
            email=user.email,
            role=user.role,
        )

        expires_at = datetime.now(UTC) + timedelta(
            days=self._settings.jwt_refresh_token_expire_days
        )
        new_token_hash = self._jwt.hash_token(new_token_pair.refresh_token)

        await self._repo.rotate_refresh_token(
            old_token_id=stored_token.id,
            new_token_hash=new_token_hash,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        await self._repo.log_audit(
            user_id=user.id,
            tenant_id=user.tenant_id,
            event_type=AuditEvent.REFRESH,
            event_status="success",
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )

        await self._repo.session.commit()

        return new_token_pair

    async def revoke_token(
        self,
        refresh_token: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        request_id: str | None = None,
    ) -> None:
        """Revocar un refresh token (logout).

        Raises:
            InvalidTokenError: Si el token no se encuentra
        """
        token_hash = self._jwt.hash_token(refresh_token)
        stored_token = await self._repo.find_refresh_token_by_hash(token_hash)

        if not stored_token:
            raise InvalidTokenError("Refresh token not found")

        await self._repo.revoke_refresh_token(stored_token)

        await self._repo.log_audit(
            user_id=stored_token.user_id,
            tenant_id=stored_token.tenant_id,
            event_type=AuditEvent.LOGOUT,
            event_status="success",
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )

        await self._repo.session.commit()

    async def change_password(
        self,
        user_id: UUID,
        current_password: str,
        new_password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        request_id: str | None = None,
    ) -> None:
        """Cambiar password de un usuario.

        Revoca todos los refresh tokens existentes por seguridad.

        Raises:
            InvalidCredentialsError: Si el password actual es incorrecto
            AuthError: Si el usuario no se encuentra
        """
        user = await self._repo.get_user_by_internal_id(user_id)

        if not user:
            raise AuthError("User not found")

        if not self._password.verify(current_password, user.password_hash):
            raise InvalidCredentialsError()

        new_hash = self._password.hash(new_password)
        await self._repo.update_user_password(user_id, new_hash)
        await self._repo.revoke_all_user_tokens(user_id)

        await self._repo.log_audit(
            user_id=user.id,
            tenant_id=user.tenant_id,
            event_type=AuditEvent.PASSWORD_CHANGE,
            event_status="success",
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )

        await self._repo.session.commit()

    async def create_refresh_token(
        self,
        user_id: UUID,
        tenant_id: UUID,
        refresh_token: str,
        device_info: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        """Crear y persistir un refresh token."""
        token_hash = self._jwt.hash_token(refresh_token)
        expires_at = datetime.now(UTC) + timedelta(
            days=self._settings.jwt_refresh_token_expire_days
        )

        await self._repo.create_refresh_token(
            user_id=user_id,
            tenant_id=tenant_id,
            token_hash=token_hash,
            expires_at=expires_at,
            device_info=device_info,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    async def get_user_by_id(self, user_id: UUID) -> AuthUser | None:
        """Buscar usuario por ID interno."""
        user = await self._repo.get_user_by_internal_id(user_id)
        if user:
            user.password_hash = ""  # type: ignore[assignment]
        return user

    async def get_user_by_email(self, email: str) -> AuthUser | None:
        """Buscar usuario por email."""
        user = await self._repo.get_user_by_email(email)
        if user:
            user.password_hash = ""  # type: ignore[assignment]
        return user
