"""CLI y FastAPI app para Auth Service."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime

import click
import uvicorn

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
