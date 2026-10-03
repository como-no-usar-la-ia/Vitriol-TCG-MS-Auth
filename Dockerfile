# Multi-stage build for Auth Service
FROM python:3.12-slim

# Defaults: docker-compose (context: project root). CI: --build-arg SVC=. --build-arg PKGS=vendor
ARG SVC=microservices/auth
ARG PKGS=packages

WORKDIR /app

# Install runtime dependencies and build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Repos completos de los packages locales: pip necesita su pyproject.toml
# para resolverlos como distribuciones (lección VIT-63: la lista manual de
# pip divergía del pyproject — sqlalchemy sin [asyncio] crasheaba en prod).
COPY ${PKGS}/mtcg-common /tmp/pkgs/mtcg-common/
COPY ${PKGS}/mtcg-common-security /tmp/pkgs/mtcg-common-security/
COPY ${PKGS}/events /tmp/pkgs/events/
COPY ${PKGS}/mtcg-nats-common /tmp/pkgs/mtcg-nats-common/

# Fuente del servicio en src-layout (lo exige [tool.setuptools.packages.find])
COPY ${SVC}/pyproject.toml /app/pyproject.toml
COPY ${SVC}/src/ /app/src/

# Deps desde los pyprojects: los mtcg-* se resuelven localmente y las
# transitivas entran solas (sqlalchemy[asyncio] trae greenlet, uvicorn[standard],
# python-dotenv, etc.). /app queda instalado en site-packages; PYTHONPATH
# preserva la compat con los mounts de hot-reload de docker-compose.
RUN pip install --no-cache-dir \
    /tmp/pkgs/mtcg-common \
    /tmp/pkgs/mtcg-common-security \
    /tmp/pkgs/events \
    /tmp/pkgs/mtcg-nats-common \
    /app \
    && rm -rf /tmp/pkgs

ENV PYTHONPATH=/app

# Create non-root user
RUN useradd -m -u 1000 auth && \
    chown -R auth:auth /app

USER auth

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8008/health')"

# Default command
CMD ["python", "-m", "auth_service.main", "serve"]
