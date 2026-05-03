"""Pytest configuration y fixtures para Auth Service tests.

Tests contra PostgreSQL real (via Docker). Los tests deben usar emails únicos.
"""

import os
from collections.abc import AsyncGenerator, Generator
from uuid import uuid4

# Forzar entorno de testing ANTES de importar módulos del servicio
os.environ["TESTING"] = "true"
os.environ["ENVIRONMENT"] = "test"
os.environ.setdefault(
    "AUTH_JWT_SECRET_KEY",
    "__REDACTADO_AUTH_JWT_SECRET_KEY__",
)
os.environ.setdefault(
    "AUTH_DATABASE_URL",
    "postgresql+asyncpg://__REDACTADO_URL_CON_CREDENCIAL_DE_MICROSERVICES_SEAR__@localhost:5432/mtcg",
)
os.environ.setdefault("AUTH_EMAIL_PROVIDER", "smtp")
os.environ.setdefault("EMAIL_SMTP_HOST", "localhost")
os.environ.setdefault("EMAIL_SMTP_PORT", "1025")

# isort: split
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from mtcg_common.db.models import AuthUser, Base, Tenant  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool  # noqa: E402

# Registrar modelos auth en Base.metadata
from auth_service.db.models import (  # noqa: F401, E402
    AuthAuditLog,
    AuthOneTimeToken,
    AuthRefreshToken,
)
from auth_service.security.auth_rate_limit import AuthRateLimiter  # noqa: E402

TEST_DATABASE_URL = os.environ.get(
    "AUTH_TEST_DATABASE_URL",
    os.environ.get(
        "AUTH_DATABASE_URL",
        "postgresql+asyncpg://__REDACTADO_URL_CON_CREDENCIAL_DE_MICROSERVICES_SEAR__@localhost:5432/mtcg",
    ),
)

_engine = None
_session_factory = None


def _ensure_engine():
    """Crear engine y session factory (lazy singleton)."""
    global _engine, _session_factory
    if _engine is None:
        _engine = create_async_engine(TEST_DATABASE_URL, echo=False, poolclass=NullPool)
        _session_factory = async_sessionmaker(
            _engine, class_=AsyncSession, expire_on_commit=False,
        )
    return _engine, _session_factory


# ── Setup de esquema (autouse) ────────────────────────────────────────


@pytest_asyncio.fixture(scope="session", autouse=True)
async def setup_schema():
    """Crea extensiones y tablas una vez por sesión de tests."""
    engine, _ = _ensure_engine()
    async with engine.begin() as conn:
        await conn.execute(text('CREATE EXTENSION IF NOT EXISTS "uuid-ossp"'))
        await conn.run_sync(Base.metadata.create_all)


# ── DB session ───────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Sesión de DB para tests contra PostgreSQL real."""
    _, session_factory = _ensure_engine()
    async with session_factory() as session:
        yield session


# ── HTTP client ──────────────────────────────────────────────────────


@pytest.fixture
def rate_limiter():
    """Rate limiter aislado para tests."""
    return AuthRateLimiter()


@pytest.fixture
def client(rate_limiter: AuthRateLimiter) -> Generator[TestClient, None, None]:
    """TestClient con DB y rate limiter configurados para test."""
    from auth_service.api.dependencies import get_auth_rate_limiter_dep  # noqa: E402
    from auth_service.main import create_app  # noqa: E402

    app = create_app()
    app.dependency_overrides[get_auth_rate_limiter_dep] = lambda: rate_limiter

    with TestClient(app) as tc:
        yield tc

    app.dependency_overrides.clear()


# ── Service fixtures ─────────────────────────────────────────────────


@pytest_asyncio.fixture
async def auth_service(db_session: AsyncSession):
    """AuthService con sesión de test (outbox real sobre la misma sesión)."""
    from auth_service.db.outbox import AuthOutboxRepository  # noqa: E402
    from auth_service.db.repository import AuthRepository  # noqa: E402
    from auth_service.services.auth_service import AuthService  # noqa: E402

    repo = AuthRepository(db_session)
    outbox = AuthOutboxRepository(db_session)
    return AuthService(repo, outbox)


# ── Helpers ──────────────────────────────────────────────────────────


async def create_test_user(
    session: AsyncSession,
    email: str = "test@example.com",
    password: str = "__REDACTADO_PASSWORD__!",
    full_name: str | None = "Test User",
    is_active: bool = True,
) -> AuthUser:
    """Crear usuario de test con tenant en PostgreSQL."""
    from auth_service.security.password import PasswordService  # noqa: E402

    tenant_id = uuid4()
    tenant = Tenant(
        id=tenant_id,
        code=f"test-{str(tenant_id)[:8]}",
        name=f"Test tenant for {email}",
        is_active=True,
        settings={},
    )
    session.add(tenant)
    await session.flush()

    password_hash = PasswordService().hash(password)
    user = AuthUser(
        tenant_id=tenant_id,
        email=email,
        password_hash=password_hash,
        full_name=full_name,
        is_active=is_active,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user
