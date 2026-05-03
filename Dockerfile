# Multi-stage build for Auth Service
FROM python:3.12-slim

# Defaults: docker-compose (context: project root). CI: --build-arg SVC=. --build-arg PKGS=vendor
ARG SVC=microservices/auth
ARG PKGS=packages

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy shared packages source
COPY ${PKGS}/mtcg-common/src/mtcg_common /app/mtcg_common/
COPY ${PKGS}/mtcg-common-security/src/mtcg_common_security /app/mtcg_common_security/
COPY ${PKGS}/events/src/mtcg_events /app/mtcg_events/
COPY ${PKGS}/mtcg-nats-common/src/mtcg_nats_common /app/mtcg_nats_common/

# Copy service source
COPY ${SVC}/src/auth_service /app/auth_service/

# Copy pyproject.toml for dependencies
COPY ${SVC}/pyproject.toml /tmp/pyproject.toml

# Install external dependencies only
RUN pip install --no-cache-dir fastapi uvicorn sqlalchemy asyncpg nats-py pydantic pydantic-settings click httpx prometheus-client structlog pyjwt bcrypt python-multipart email-validator

# Set PYTHONPATH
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
