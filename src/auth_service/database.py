"""Conexión a base de datos para Auth Service."""

from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from auth_service.config import get_settings


_settings = get_settings()
_engine = None
_async_session_maker = None


def init_db() -> None:
    """Inicializar engine de base de datos."""
    global _engine, _async_session_maker

    _engine = create_async_engine(
        _settings.database_url,
        echo=_settings.log_level.upper() == "DEBUG",
        pool_size=10,
        max_overflow=20,
    )

    _async_session_maker = async_sessionmaker(
        _engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )


@asynccontextmanager
async def get_session():
    """Obtener sesión de base de datos."""
    if _async_session_maker is None:
        init_db()

    async with _async_session_maker() as session:
        yield session


async def get_async_session():
    """Dependency de FastAPI para obtener sesión de DB."""
    async with get_session() as session:
        yield session


async def close_db() -> None:
    """Cerrar conexiones de base de datos."""
    global _engine, _async_session_maker
    if _engine:
        await _engine.dispose()
        _engine = None
        _async_session_maker = None
