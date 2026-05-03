"""Outbox relay para Auth Service.

Publica eventos de auth en NATS JetStream desde la tabla unificada
`outbox_event_unified`. Usa BaseOutboxRelay del package mtcg-nats-common.
"""

from mtcg_nats_common import BaseOutboxRelay, BaseOutboxRepository
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.database import get_session
from auth_service.db.outbox import SERVICE_NAME, AuthOutboxRepository


class AuthOutboxRelay(BaseOutboxRelay):
    """Relay del outbox de auth → NATS JetStream."""

    @property
    def service_name(self) -> str:
        return SERVICE_NAME

    def create_session(self) -> AsyncSession:
        return get_session()

    def get_repository(self, session: AsyncSession) -> BaseOutboxRepository:
        return AuthOutboxRepository(session)
