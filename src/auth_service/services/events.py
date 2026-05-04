"""Helpers para construir envelopes de eventos de dominio del Auth Service."""

from datetime import UTC, datetime
from uuid import NAMESPACE_DNS, UUID, uuid4, uuid5

from mtcg_events import UserUpdatedEvent

# Namespace para event_ids determinísticos del backfill. Mantenerlo estable
# (cambiarlo invalidaría la idempotencia de corridas previas).
_BACKFILL_NAMESPACE = uuid5(NAMESPACE_DNS, "auth-service.backfill.user-profile")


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


def build_user_backfill_event(
    *,
    user_id: UUID,
    full_name: str | None,
    avatar_id: str | None,
) -> UserUpdatedEvent:
    """Variante para backfill: event_id determinístico (uuid5 sobre user_id).

    Why: el outbox tiene UNIQUE(service_name, event_id), así que correr el
    script de backfill dos veces no genera filas duplicadas — la segunda
    inserción choca con la constraint y se ignora a nivel del caller.
    """
    eid = uuid5(_BACKFILL_NAMESPACE, str(user_id))
    return UserUpdatedEvent.create(
        event_id=eid,
        occurred_at=datetime.now(UTC),
        tenant_id=str(user_id),
        correlation_id=f"auth-bf-{uuid4().hex[:12]}",
        idempotency_key=f"auth-bf-{eid.hex}",
        user_id=user_id,
        full_name=full_name,
        avatar_id=avatar_id,
        created=False,
    )
