"""FastAPI dependencies para Auth Service.

DI para sesiones de DB, usuario autenticado, rate limiter y services.
"""

from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.database import get_session
from auth_service.db.outbox import AuthOutboxRepository
from auth_service.db.repository import AuthRepository
from auth_service.security import auth_rate_limit
from auth_service.security.auth_rate_limit import get_auth_rate_limiter
from auth_service.services.audit_service import AuditService
from auth_service.services.auth_service import AuthService

# ── Database session ─────────────────────────────────────────────────


async def get_db_session():
    """Obtener sesión de DB para el request.

    Yields:
        AsyncSession con auto-commit/rollback.
    """
    async with get_session() as session:
        yield session


DbSession = Annotated[AsyncSession, Depends(get_db_session)]


# ── Current user ─────────────────────────────────────────────────────


class CurrentUser:
    """Usuario autenticado extraído del JWT via middleware.

    El middleware JWT setea request.state.{user_id, tenant_id, email, role}.
    """

    def __init__(
        self,
        user_id: str,
        tenant_id: str,
        email: str,
        role: str,
    ) -> None:
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.email = email
        self.role = role

    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def id(self) -> str:
        """Alias para user_id."""
        return self.user_id


async def get_current_user_optional(request: Request) -> CurrentUser | None:
    """Obtener usuario autenticado (opcional). Retorna None si no hay auth."""
    user_id = getattr(request.state, "user_id", None)
    tenant_id = getattr(request.state, "tenant_id", None)
    email = getattr(request.state, "email", None)
    role = getattr(request.state, "role", "user")

    if not user_id or not tenant_id or not email:
        return None

    return CurrentUser(
        user_id=user_id,
        tenant_id=tenant_id,
        email=email,
        role=role,
    )


async def get_current_user(request: Request) -> CurrentUser:
    """Obtener usuario autenticado (__REDACTADO_AUTH__). Lanza 401 si no hay auth."""
    user_id = getattr(request.state, "user_id", None)
    tenant_id = getattr(request.state, "tenant_id", None)
    email = getattr(request.state, "email", None)
    role = getattr(request.state, "role", "user")

    if not user_id or not tenant_id or not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return CurrentUser(
        user_id=user_id,
        tenant_id=tenant_id,
        email=email,
        role=role,
    )


async def require_admin(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:  # noqa: B008
    """Requiere rol admin."""
    if not user.is_admin():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )
    return user


# ── Type aliases ─────────────────────────────────────────────────────

CurrentUserOptional = Annotated[CurrentUser | None, Depends(get_current_user_optional)]
AuthCurrentUser = Annotated[CurrentUser, Depends(get_current_user)]
AdminUser = Annotated[CurrentUser, Depends(require_admin)]


# ── Service factories ────────────────────────────────────────────────


async def get_auth_repo(session: DbSession) -> AuthRepository:
    """Obtener AuthRepository con sesión inyectada."""
    return AuthRepository(session)


AuthRepoDep = Annotated[AuthRepository, Depends(get_auth_repo)]


async def get_auth_outbox(session: DbSession) -> AuthOutboxRepository:
    """Obtener AuthOutboxRepository con sesión inyectada."""
    return AuthOutboxRepository(session)


AuthOutboxDep = Annotated[AuthOutboxRepository, Depends(get_auth_outbox)]


async def get_auth_service(
    repo: AuthRepoDep, outbox: AuthOutboxDep,
) -> AuthService:
    """Obtener AuthService con repositorio y outbox inyectados."""
    return AuthService(repo, outbox)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]


async def get_audit_service(repo: AuthRepoDep) -> AuditService:
    """Obtener AuditService con repositorio inyectado."""
    return AuditService(repo)


AuditServiceDep = Annotated[AuditService, Depends(get_audit_service)]


async def get_auth_rate_limiter_dep():
    """Obtener instancia del rate limiter."""
    return get_auth_rate_limiter()


AuthRateLimiterDep = Annotated[auth_rate_limit.AuthRateLimiter, Depends(get_auth_rate_limiter_dep)]


__all__ = [
    "get_db_session",
    "DbSession",
    "CurrentUser",
    "get_current_user",
    "get_current_user_optional",
    "require_admin",
    "CurrentUserOptional",
    "AuthCurrentUser",
    "AdminUser",
    "get_auth_repo",
    "AuthRepoDep",
    "get_auth_outbox",
    "AuthOutboxDep",
    "get_auth_service",
    "AuthServiceDep",
    "get_audit_service",
    "AuditServiceDep",
    "AuthRateLimiterDep",
]
