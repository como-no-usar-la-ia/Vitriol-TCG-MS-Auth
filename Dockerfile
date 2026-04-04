# Multi-stage build for Auth Service
FROM python:3.12-slim

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy shared packages source
COPY packages/mtcg-common/src/mtcg_common /app/mtcg_common/

# Copy service source
COPY microservices/auth/src/auth_service /app/auth_service/

# Copy pyproject.toml for dependencies
COPY microservices/auth/pyproject.toml /tmp/pyproject.toml

# Install external dependencies only
RUN pip install --no-cache-dir fastapi uvicorn sqlalchemy asyncpg pydantic pydantic-settings click httpx prometheus-client structlog pyjwt bcrypt python-multipart email-validator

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
