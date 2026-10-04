"""CLI y FastAPI app para Auth Service."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime

import click
import uvicorn
from mtcg_common.security.url_redaction import redact_url

from auth_service.config import get_settings

settings = get_settings()


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """Auth Service — Autenticación y gestión de identidad para Vitriol TCG."""
    pass


@cli.command()
@click.option("--host", default="0.0.0.0", help="Host to bind to")
@click.option("--port", default=8008, type=int, help="Port to bind to")
@click.option("--reload", is_flag=True, help="Enable auto-reload")
def serve(host: str, port: int, reload: bool):
    """Iniciar servidor HTTP."""
    uvicorn.run(
        "auth_service.main:app",
        host=host,
        port=port,
        reload=reload,
    )


@cli.command()
def health():
    """Verificar salud del servicio."""
    import httpx

    url = f"http://localhost:{settings.api_port}/health"
    try:
        response = httpx.get(url, timeout=5)
        click.echo(response.json())
    except Exception as e:
        click.echo(f"Health check falló: {e}", err=True)
        raise click.Abort() from e


@cli.command("outbox-relay")
def outbox_relay():
    """Worker que publica los eventos de auth pendientes a NATS JetStream."""
    import asyncio
    import logging
    import signal
    import sys

    from nats import connect

    from auth_service.database import init_db
    from auth_service.nats.publisher import AuthOutboxRelay

    logging.basicConfig(
        level=settings.log_level.upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("auth.outbox-relay")

    async def run() -> None:
        init_db()
        nc = await connect(settings.nats_url)
        js = nc.jetstream()
        relay = AuthOutboxRelay(js=js)

        def _shutdown(_sig, _frame):
            logger.info("Shutdown signal recibido")
            sys.exit(0)

        signal.signal(signal.SIGINT, _shutdown)
        signal.signal(signal.SIGTERM, _shutdown)

        logger.info("Iniciando auth outbox-relay (nats=%s)", redact_url(settings.nats_url))
        try:
            await relay.start()
            while True:
                await asyncio.sleep(60)
        except KeyboardInterrupt:
            logger.info("Interrupción recibida, deteniendo...")
        finally:
            await relay.stop()
            await nc.close()

    asyncio.run(run())


@cli.command("backfill-user-profile-cache")
@click.option("--batch-size", default=200, type=int, help="Tamaño de batch.")
@click.option(
    "--dry-run",
    is_flag=True,
    help="Cuenta usuarios y eventos a emitir sin escribir al outbox.",
)
@click.option(
    "--user-id",
    "user_id_args",
    multiple=True,
    help="Limita el backfill a estos UUIDs (repetible). Si no se pasa, recorre toda la tabla.",
)
def backfill_user_profile_cache_cmd(
    batch_size: int, dry_run: bool, user_id_args: tuple[str, ...],
):
    """Backfill: emite evt.auth.user_updated.v1 al outbox por cada auth_user.

    El consumer en social procesa cada evento con UPSERT idempotente. Correr
    el comando dos veces es seguro: el segundo intento choca con la
    UNIQUE constraint del outbox y cuenta como skip.
    """
    import asyncio
    import logging
    from uuid import UUID

    from auth_service.database import close_db, get_session, init_db
    from auth_service.services.backfill import backfill_user_profile_cache

    logging.basicConfig(
        level=settings.log_level.upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("auth.backfill-user-profile-cache")

    user_ids: list[UUID] | None = (
        [UUID(s) for s in user_id_args] if user_id_args else None
    )

    async def run() -> None:
        init_db()
        try:
            async with get_session() as session:
                stats = await backfill_user_profile_cache(
                    session,
                    batch_size=batch_size,
                    dry_run=dry_run,
                    user_ids=user_ids,
                )
        finally:
            await close_db()

        mode = "DRY-RUN" if dry_run else "APPLY"
        logger.info(
            "[%s] users=%d emitted=%d skipped_duplicate=%d",
            mode, stats.total_users, stats.emitted, stats.skipped_duplicate,
        )
        click.echo(
            f"{mode}: users={stats.total_users} emitted={stats.emitted} "
            f"skipped_duplicate={stats.skipped_duplicate}",
        )

    asyncio.run(run())


@asynccontextmanager
async def lifespan(app):
    """Gestionar ciclo de vida de la aplicación."""
    from auth_service.database import close_db, init_db

    init_db()
    yield
    await close_db()


def create_app():
    """Crear aplicación FastAPI."""
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware

    from auth_service.api.middleware.auth import JWTAuthMiddleware
    from auth_service.api.routes.auth import router as auth_router

    app = FastAPI(
        title="Auth Service",
        description="Autenticación, registro, JWT, gestión de identidad",
        version="0.1.0",
        lifespan=lifespan,
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # JWT middleware — skip paths públicos
    app.add_middleware(JWTAuthMiddleware)

    # Health routes
    @app.get("/health")
    async def health_check():
        return {"status": "healthy", "service": "auth-service"}

    @app.get("/")
    async def root():
        return {
            "service": "auth-service",
            "version": "0.1.0",
            "status": "running",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    # Auth routes — 13 endpoints
    app.include_router(auth_router, prefix="/api/v1/auth", tags=["Authentication"])

    return app


app = create_app()


if __name__ == "__main__":
    cli()
