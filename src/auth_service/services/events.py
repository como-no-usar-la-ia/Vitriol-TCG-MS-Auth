"""Helpers para construir envelopes de eventos de dominio del Auth Service."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from mtcg_events import UserUpdatedEvent


def build_user_updated_event(
    *,
    user_id: UUID,
    full_name: str | None,
    avatar_id: str | None,
    created: bool,
) -> UserUpdatedEvent:
    """Construye el envelope con event_id/correlation/idempotency cortos
    (varchar(100) en la tabla outbox)."""
    eid = uuid4()
    return UserUpdatedEvent.create(
        event_id=eid,
        occurred_at=datetime.now(UTC),
        tenant_id=str(user_id),
        correlation_id=f"auth-{uuid4().hex[:12]}",
        idempotency_key=f"auth-{eid.hex}",
        user_id=user_id,
        full_name=full_name,
        avatar_id=avatar_id,
        created=created,
    )
