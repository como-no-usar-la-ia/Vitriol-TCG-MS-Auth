"""Data access layer for Auth Service.

Encapsula todas las queries SQLAlchemy para tablas de auth.
La capa de servicios usa este repositorio en lugar de escribir queries directamente.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from mtcg_common.db.models import AuthUser, Tenant
from sqlalchemy import and_, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.db.models import AuthAuditLog, AuthOneTimeToken, AuthRefreshToken


class AuthRepository:
    """Repositorio para operaciones de datos del Auth Service.

    Recibe la sesión SQL desde afuera (inyectada por el service layer).
    NO maneja commit/rollback — eso es responsabilidad del caller.
    """

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # ── Users ──────────────────────────────────────────────────────

    async def get_user_by_internal_id(self, user_id: UUID) -> AuthUser | None:
        """Buscar usuario por ID interno de la base de datos."""
        result = await self.session.execute(
            select(AuthUser).where(AuthUser.id == user_id)
        )
        return result.scalar_one_or_none()

    async def get_user_by_public_id(self, user_id: UUID) -> AuthUser | None:
        """Buscar usuario por public user_id."""
        result = await self.session.execute(
            select(AuthUser).where(AuthUser.user_id == user_id)
        )
        return result.scalar_one_or_none()

    async def get_user_by_email(self, email: str) -> AuthUser | None:
        """Buscar usuario por email."""
        result = await self.session.execute(
            select(AuthUser).where(AuthUser.email == email)
        )
        return result.scalar_one_or_none()

    async def get_active_user_by_email(self, email: str) -> AuthUser | None:
        """Buscar usuario activo por email."""
        result = await self.session.execute(
            select(AuthUser).where(
                AuthUser.email == email,
                AuthUser.is_active == True,  # noqa: E712
            )
        )
        return result.scalar_one_or_none()

    async def get_unverified_user_by_email(self, email: str) -> AuthUser | None:
        """Buscar usuario activo y no verificado por email."""
        result = await self.session.execute(
            select(AuthUser).where(
                AuthUser.email == email,
                AuthUser.is_active == True,  # noqa: E712
                AuthUser.is_verified == False,  # noqa: E712
            )
        )
        return result.scalar_one_or_none()

    async def update_user_login(self, user_id: UUID) -> None:
        """Actualizar last_login_at del usuario."""
        user = await self.get_user_by_internal_id(user_id)
        if user:
            user.last_login_at = datetime.now(UTC)

    async def update_user_password(self, user_id: UUID, password_hash: str) -> None:
        """Actualizar password del usuario."""
        user = await self.get_user_by_internal_id(user_id)
        if user:
            user.password_hash = password_hash
            user.updated_at = datetime.now(UTC)

    async def verify_user_email(self, user_id: UUID) -> None:
        """Marcar email como verificado."""
        user = await self.get_user_by_internal_id(user_id)
        if user:
            now = datetime.now(UTC)
            user.is_verified = True
            user.verified_at = now
            user.updated_at = now

    async def update_user_profile(
        self,
        user_id: UUID,
        full_name: str | None = None,
        avatar_id: str | None = None,
    ) -> AuthUser | None:
        """Actualizar perfil del usuario."""
        user = await self.get_user_by_internal_id(user_id)
        if not user:
            return None
        if full_name is not None:
            user.full_name = full_name
        if avatar_id is not None:
            user.avatar_id = avatar_id
        user.updated_at = datetime.now(UTC)
        await self.session.flush()
        return user

    # ── Tenant ─────────────────────────────────────────────────────

    async def create_tenant(self, tenant: Tenant) -> None:
        """Persistir un tenant nuevo (auto-provisionado en registro)."""
        self.session.add(tenant)

    # ── Refresh Tokens ─────────────────────────────────────────────

    async def find_active_refresh_token_by_hash(
        self, token_hash: str
    ) -> tuple[AuthRefreshToken, AuthUser] | None:
        """Buscar refresh token activo + su usuario por hash."""
        result = await self.session.execute(
            select(AuthRefreshToken, AuthUser)
            .join(AuthUser, AuthRefreshToken.user_id == AuthUser.id)
            .where(
                and_(
                    AuthRefreshToken.token_hash == token_hash,
                    AuthRefreshToken.is_revoked == False,  # noqa: E712
                )
            )
        )
        row = result.first()
        return (row[0], row[1]) if row else None

    async def find_refresh_token_by_hash(
        self, token_hash: str
    ) -> AuthRefreshToken | None:
        """Buscar refresh token (no revocado) por hash sin join."""
        result = await self.session.execute(
            select(AuthRefreshToken).where(
                and_(
                    AuthRefreshToken.token_hash == token_hash,
                    AuthRefreshToken.is_revoked == False,  # noqa: E712
                )
            )
        )
        return result.scalar_one_or_none()

    async def get_refresh_token_by_id(self, token_id: UUID) -> AuthRefreshToken | None:
        """Buscar refresh token por ID."""
        result = await self.session.execute(
            select(AuthRefreshToken).where(AuthRefreshToken.id == token_id)
        )
        return result.scalar_one_or_none()

    async def get_user_active_sessions(
        self, user_id: UUID
    ) -> list[AuthRefreshToken]:
        """Listar sesiones activas (no revocadas, no expiradas) de un usuario."""
        now = datetime.now(UTC)
        result = await self.session.execute(
            select(AuthRefreshToken)
            .where(
                AuthRefreshToken.user_id == user_id,
                AuthRefreshToken.is_revoked == False,  # noqa: E712
                AuthRefreshToken.expires_at > now,
            )
            .order_by(AuthRefreshToken.last_used_at.desc())
        )
        return list(result.scalars().all())

    async def find_user_device(
        self, user_id: UUID, device_id: UUID
    ) -> AuthRefreshToken | None:
        """Buscar sesión específica de un usuario por ID de token."""
        result = await self.session.execute(
            select(AuthRefreshToken).where(
                AuthRefreshToken.id == device_id,
                AuthRefreshToken.user_id == user_id,
                AuthRefreshToken.is_revoked == False,  # noqa: E712
            )
        )
        return result.scalar_one_or_none()

    async def get_active_tokens_for_user(self, user_id: UUID) -> list[AuthRefreshToken]:
        """Obtener todos los tokens activos de un usuario (para revocar en batch)."""
        result = await self.session.execute(
            select(AuthRefreshToken).where(
                and_(
                    AuthRefreshToken.user_id == user_id,
                    AuthRefreshToken.is_revoked == False,  # noqa: E712
                )
            )
        )
        return list(result.scalars().all())

    async def create_refresh_token(
        self,
        user_id: UUID,
        tenant_id: UUID,
        token_hash: str,
        expires_at: datetime,
        device_info: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> AuthRefreshToken:
        """Crear y persistir un refresh token."""
        now = datetime.now(UTC)
        token = AuthRefreshToken(
            user_id=user_id,
            tenant_id=tenant_id,
            token_hash=token_hash,
            device_info=device_info,
            expires_at=expires_at,
            last_used_at=now,
            last_used_ip=ip_address,
            last_used_user_agent=user_agent,
        )
        self.session.add(token)
        await self.session.flush()
        return token

    async def rotate_refresh_token(
        self,
        old_token_id: UUID,
        new_token_hash: str,
        expires_at: datetime,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> AuthRefreshToken:
        """Rotar refresh token: revocar viejo, crear nuevo, vincular."""
        # Revocar viejo
        old_token = await self.get_refresh_token_by_id(old_token_id)
        if not old_token:
            raise ValueError(f"Token {old_token_id} not found")

        old_token.is_revoked = True
        old_token.revoked_at = datetime.now(UTC)

        # Crear nuevo
        new_token = await self.create_refresh_token(
            user_id=old_token.user_id,
            tenant_id=old_token.tenant_id,
            token_hash=new_token_hash,
            expires_at=expires_at,
            device_info=old_token.device_info,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        # Vincular viejo → nuevo
        old_token.rotated_to_id = new_token.id

        return new_token

    async def revoke_refresh_token(self, token: AuthRefreshToken) -> None:
        """Marcar un refresh token como revocado."""
        token.is_revoked = True
        token.revoked_at = datetime.now(UTC)

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        """Revocar todos los refresh tokens activos de un usuario."""
        tokens = await self.get_active_tokens_for_user(user_id)
        now = datetime.now(UTC)
        for token in tokens:
            token.is_revoked = True
            token.revoked_at = now

    async def revoke_same_device_sessions(
        self, user_id: UUID, user_agent: str
    ) -> None:
        """Revocar sesiones previas del mismo dispositivo."""
        now = datetime.now(UTC)
        await self.session.execute(
            update(AuthRefreshToken)
            .where(
                AuthRefreshToken.user_id == user_id,
                AuthRefreshToken.last_used_user_agent == user_agent,
                AuthRefreshToken.is_revoked == False,  # noqa: E712
                AuthRefreshToken.expires_at > now,
            )
            .values(is_revoked=True, revoked_at=now)
        )

    # ── One-Time Tokens ────────────────────────────────────────────

    async def create_one_time_token(
        self,
        user_id: UUID,
        token_hash: str,
        token_type: str,
        expires_at: datetime,
    ) -> AuthOneTimeToken:
        """Crear y persistir un token de un solo uso."""
        token = AuthOneTimeToken(
            user_id=user_id,
            token_hash=token_hash,
            token_type=token_type,
            expires_at=expires_at,
        )
        self.session.add(token)
        await self.session.flush()
        return token

    async def find_valid_one_time_token(
        self, token_hash: str, token_type: str
    ) -> AuthOneTimeToken | None:
        """Buscar token de un solo uso válido (no usado, no expirado)."""
        now = datetime.now(UTC)
        result = await self.session.execute(
            select(AuthOneTimeToken).where(
                AuthOneTimeToken.token_hash == token_hash,
                AuthOneTimeToken.token_type == token_type,
                AuthOneTimeToken.used_at.is_(None),
                AuthOneTimeToken.expires_at > now,
            )
        )
        return result.scalar_one_or_none()

    async def mark_one_time_token_used(self, token: AuthOneTimeToken) -> None:
        """Marcar token como usado."""
        token.used_at = datetime.now(UTC)

    async def delete_expired_one_time_tokens(
        self, user_id: UUID, token_type: str
    ) -> None:
        """Limpiar tokens expirados de un usuario y tipo."""
        now = datetime.now(UTC)
        await self.session.execute(
            delete(AuthOneTimeToken).where(
                AuthOneTimeToken.user_id == user_id,
                AuthOneTimeToken.token_type == token_type,
                AuthOneTimeToken.expires_at < now,
            )
        )

    # ── Audit Log ──────────────────────────────────────────────────

    async def log_audit(
        self,
        user_id: UUID | None,
        tenant_id: UUID,
        event_type: str,
        event_status: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuthAuditLog:
        """Registrar evento de autenticación en audit log."""
        audit_log = AuthAuditLog(
            user_id=user_id,
            tenant_id=tenant_id,
            event_type=event_type,
            event_status=event_status,
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
            metadata=metadata or {},
        )
        self.session.add(audit_log)
        await self.session.flush()
        return audit_log
