"""Tests del backfill de UserProfileCache.

Trabajan contra la DB real `mtcg` compartida con muchos otros usuarios. Por
eso pasamos `user_ids=` al backfill — para aislar el efecto a los seeds del
test sin tocar el resto de la tabla.
"""

import time
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.services.backfill import backfill_user_profile_cache
from tests.conftest import create_test_user

_run_id = f"bf{int(time.time())}{uuid4().hex[:4]}"
_email_counter = 0


def _unique_email() -> str:
    global _email_counter
    _email_counter += 1
    return f"bf{_email_counter}.{_run_id}@test.dev"


async def _seed_users(session: AsyncSession, n: int) -> list:
    users = []
    for i in range(n):
        u = await create_test_user(
            session, email=_unique_email(), full_name=f"User {i}",
        )
        users.append(u)
    return users


async def _outbox_count_for_users(session: AsyncSession, user_ids: list[str]) -> int:
    result = await session.execute(
        text("""
            SELECT count(*) FROM outbox_event_unified
            WHERE service_name = 'auth'
              AND event_type = 'evt.auth.user_updated.v1'
              AND tenant_id = ANY(:ids)
        """),
        {"ids": user_ids},
    )
    return result.scalar_one()


@pytest.mark.asyncio
async def test_emits_one_event_per_user(db_session: AsyncSession):
    users = await _seed_users(db_session, 3)
    ids = [u.id for u in users]
    str_ids = [str(uid) for uid in ids]

    stats = await backfill_user_profile_cache(
        db_session, batch_size=10, user_ids=ids,
    )

    assert stats.total_users == 3
    assert stats.emitted == 3
    assert stats.skipped_duplicate == 0
    assert await _outbox_count_for_users(db_session, str_ids) == 3


@pytest.mark.asyncio
async def test_idempotent_running_twice_does_not_duplicate(db_session: AsyncSession):
    users = await _seed_users(db_session, 4)
    ids = [u.id for u in users]
    str_ids = [str(uid) for uid in ids]

    first = await backfill_user_profile_cache(
        db_session, batch_size=10, user_ids=ids,
    )
    assert first.emitted == 4
    assert first.skipped_duplicate == 0

    second = await backfill_user_profile_cache(
        db_session, batch_size=10, user_ids=ids,
    )
    assert second.emitted == 0
    assert second.skipped_duplicate == 4

    assert await _outbox_count_for_users(db_session, str_ids) == 4


@pytest.mark.asyncio
async def test_dry_run_does_not_write(db_session: AsyncSession):
    users = await _seed_users(db_session, 2)
    ids = [u.id for u in users]
    str_ids = [str(uid) for uid in ids]

    stats = await backfill_user_profile_cache(
        db_session, batch_size=10, dry_run=True, user_ids=ids,
    )

    assert stats.emitted == 2
    assert stats.skipped_duplicate == 0
    assert await _outbox_count_for_users(db_session, str_ids) == 0


@pytest.mark.asyncio
async def test_batches_walk_all_users(db_session: AsyncSession):
    users = await _seed_users(db_session, 5)
    ids = [u.id for u in users]
    str_ids = [str(uid) for uid in ids]

    stats = await backfill_user_profile_cache(
        db_session, batch_size=2, user_ids=ids,
    )

    assert stats.total_users == 5
    assert stats.emitted == 5
    assert await _outbox_count_for_users(db_session, str_ids) == 5
