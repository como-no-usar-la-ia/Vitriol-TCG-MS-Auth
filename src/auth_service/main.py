"""CLI y FastAPI app para Auth Service."""

import click
import uvicorn
from contextlib import asynccontextmanager
from datetime import datetime, timezone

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
        raise click.Abort()


@asynccontextmanager
async def lifespan(app):
    """Gestionar ciclo de vida de la aplicación."""
    from auth_service.database import init_db, close_db

    init_db()
    yield
    await close_db()


def create_app():
    """Crear aplicación FastAPI."""
    from fastapi import FastAPI

    app = FastAPI(
        title="Auth Service",
        description="Autenticación, registro, JWT, gestión de identidad",
        version="0.1.0",
        lifespan=lifespan,
    )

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
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # Auth routes se agregarán en el siguiente chunk
    # from auth_service.api.routes.auth import router as auth_router
    # app.include_router(auth_router)

    return app


app = create_app()


if __name__ == "__main__":
    cli()
