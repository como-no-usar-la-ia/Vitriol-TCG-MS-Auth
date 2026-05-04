"""Backfill de UserProfileCache desde auth_user.

Itera sobre `auth_user` y emite `evt.auth.user_updated.v1` (created=False) al
outbox por cada usuario. El `auth-outbox-relay` los publica a NATS y el
`social-user-profile-consumer` actualiza `social_user_profile_cache`.

Idempotente: el `event_id` se deriva determinísticamente del user_id
(uuid5), así que correr el backfill dos veces choca con
`UNIQUE(service_name, event_id)` en la segunda corrida y se cuenta como skip.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from mtcg_common.db.models import AuthUser
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.db.outbox import AuthOutboxRepository
from auth_service.services.events import build_user_backfill_event


@dataclass
class BackfillStats:
    total_users: int = 0
    emitted: int = 0
    skipped_duplicate: int = 0


async def backfill_user_profile_cache(
    session: AsyncSession,
    *,
    batch_size: int = 200,
    dry_run: bool = False,
    user_ids: Sequence[UUID] | None = None,
) -> BackfillStats:
    """Emite eventos de backfill al outbox de auth.

    Each user → 1 evento. Cada batch se commitea por separado para que una
    interrupción larga no pierda lo emitido. Cada inserción que choca con
    la UNIQUE constraint del outbox se cuenta como skip silencioso.

    Si `user_ids` se pasa, sólo procesa esos usuarios — útil para reintentos
    puntuales o tests aislados. Si es None, recorre toda la tabla.
    """
    outbox = AuthOutboxRepository(session)
    stats = BackfillStats()

    offset = 0
    while True:
        # Materializamos tuplas (id, full_name, avatar_id). Si usáramos
        # objects ORM, el rollback dentro del loop expira sus attributes
        # y el siguiente acceso intenta lazy-load, que en async rompe
        # con MissingGreenlet.
        query = (
            select(AuthUser.id, AuthUser.full_name, AuthUser.avatar_id)
            .order_by(AuthUser.created_at, AuthUser.id)
        )
        if user_ids is not None:
            query = query.where(AuthUser.id.in_(user_ids))
        batch = (await session.execute(
            query.offset(offset).limit(batch_size),
        )).all()

        if not batch:
            break

        stats.total_users += len(batch)
        for user_id, full_name, avatar_id in batch:
            event = build_user_backfill_event(
                user_id=user_id,
                full_name=full_name,
                avatar_id=avatar_id,
            )
            if dry_run:
                stats.emitted += 1
                continue

            try:
                await outbox.insert(event)
                await session.commit()
                stats.emitted += 1
            except IntegrityError:
                await session.rollback()
                stats.skipped_duplicate += 1

        offset += batch_size

    return stats
