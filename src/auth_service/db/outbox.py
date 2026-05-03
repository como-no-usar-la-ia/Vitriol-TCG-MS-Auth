"""Repositorio outbox para Auth Service.

Reusa la tabla unificada `outbox_event_unified` filtrada por `service_name='auth'`.
"""

from mtcg_nats_common import BaseOutboxRepository

SERVICE_NAME = "auth"


class AuthOutboxRepository(BaseOutboxRepository):
    """Outbox del Auth Service. Hereda toda la lógica de BaseOutboxRepository."""

    @property
    def service_name(self) -> str:
        return SERVICE_NAME
