"""Audit service para el Auth Service.

Loguea eventos de autenticación al AuthAuditLog (via AuthRepository)
y a stdout via structlog. Versión simplificada del AuditService del BFF:
solo maneja eventos de auth (no workflow).
"""

from typing import Any
from uuid import UUID

import structlog

from auth_service.db.repository import AuthRepository

logger = structlog.get_logger()


class AuditService:
    """Service para audit logging de eventos de autenticación.

    Combina escritura a DB (via AuthRepository) y logging a stdout (via structlog).
    """

    def __init__(self, repo: AuthRepository) -> None:
        self._repo = repo

    async def log_auth_event(
        self,
        event_type: str,
        tenant_id: UUID | str,
        user_id: UUID | None = None,
        success: bool = True,
        error_message: str | None = None,
        request_id: str | None = None,
        correlation_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        **details: Any,
    ) -> None:
        """Loguear evento de autenticación a DB y stdout.

        Args:
            event_type: Tipo de evento (login_success, login_failed, logout, etc.)
            tenant_id: Tenant UUID o string
            user_id: User UUID (opcional)
            success: Si la operación fue exitosa
            error_message: Mensaje de error si falló
            request_id: Request ID para tracing
            correlation_id: Correlation ID para distributed tracing
            ip_address: IP del cliente
            user_agent: User agent del cliente
            **details: Metadata adicional
        """
        event_status = "success" if success else "failure"

        # Escribir a DB via repositorio
        tenant_uuid = tenant_id if isinstance(tenant_id, UUID) else None
        if tenant_uuid:
            try:
                await self._repo.log_audit(
                    user_id=user_id,
                    tenant_id=tenant_uuid,
                    event_type=event_type,
                    event_status=event_status,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    request_id=request_id,
                    metadata=details if details else None,
                )
                await self._repo.session.flush()
            except Exception:
                logger.warning("Failed to write auth audit log to DB", exc_info=True)

        # Loguear a stdout via structlog
        log_method = logger.info if success else logger.warning
        log_method(
            event_type,
            event_category="auth",
            success=success,
            reason=error_message,
            user_id=str(user_id) if user_id else None,
            tenant_id=str(tenant_id),
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
            correlation_id=correlation_id,
            **details,
        )
