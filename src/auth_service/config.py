"""Configuración del Auth Service."""

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import SettingsConfigDict

from mtcg_common.config import BaseServiceSettings
from mtcg_common.security.config_validator import (
    is_insecure_default,
)


class Settings(BaseServiceSettings):
    """Auth Service settings."""

    model_config = SettingsConfigDict(
        env_prefix="AUTH_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Database
    database_url: str = Field(
        default_factory=lambda: os.environ.get(
            "AUTH_DATABASE_URL",
            os.environ.get(
                "DATABASE_URL",
                "postgresql+asyncpg://__REDACTADO_URL_CON_CREDENCIAL_DE_MICROSERVICES_SEAR__@localhost:5432/mtcg"
            )
        ),
        description="PostgreSQL connection URL with async driver",
    )

    # HTTP API
    api_port: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_API_PORT", "8008")),
        description="Auth service API port",
    )

    # Service
    service_name: str = "auth-service"

    # Logging
    log_format: Literal["json", "text"] = Field(
        default_factory=lambda: os.environ.get("AUTH_LOG_FORMAT", "json"),
        description="Log format (json or text)",
    )
    log_level: str = Field(
        default_factory=lambda: os.environ.get("AUTH_LOG_LEVEL", "INFO"),
        description="Log level",
    )
    environment: str = Field(
        default_factory=lambda: os.environ.get("ENVIRONMENT", "development"),
        description="Environment (development, staging, production)",
    )

    # JWT
    jwt_secret_key: str = Field(
        default_factory=lambda: os.environ.get(
            "AUTH_JWT_SECRET_KEY",
            os.environ.get(
                "BFF_JWT_SECRET_KEY",
                "change-this-secret-key-in-production"
            )
        ),
        description="Secret key for JWT signing. Must be at least 32 characters in production.",
        min_length=16,
    )
    jwt_algorithm: str = Field(
        default_factory=lambda: os.environ.get("AUTH_JWT_ALGORITHM", "HS256"),
        description="JWT signing algorithm",
    )
    jwt_access_token_expire_minutes: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "60")),
        description="JWT access token expiration (minutes)",
    )
    jwt_refresh_token_expire_days: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_JWT_REFRESH_TOKEN_EXPIRE_DAYS", "30")),
        description="JWT refresh token expiration (days)",
    )

    # Auth Rate Limiting
    auth_rate_limit_max_per_ip: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_RATE_LIMIT_MAX_PER_IP", "10")),
        description="Max failed auth attempts per IP per window",
    )
    auth_rate_limit_max_per_email: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_RATE_LIMIT_MAX_PER_EMAIL", "5")),
        description="Max failed auth attempts per email per window",
    )
    auth_rate_limit_window_seconds: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", "900")),
        description="Auth rate limit window in seconds (default 900 = 15 min)",
    )
    auth_rate_limit_lockout_seconds: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_RATE_LIMIT_LOCKOUT_SECONDS", "3600")),
        description="Auth lockout duration in seconds (default 3600 = 1 hour)",
    )
    auth_rate_limit_cleanup_interval: int = Field(
        default_factory=lambda: int(os.environ.get("AUTH_RATE_LIMIT_CLEANUP_INTERVAL", "100")),
        description="Number of checks before running auth rate limit cleanup",
    )

    # Trusted Proxies
    trusted_proxy_cidrs: list[str] = Field(
        default_factory=lambda: [
            c.strip() for c in os.environ.get(
                "AUTH_TRUSTED_PROXY_IPS", "127.0.0.1,172.0.0.0/8,192.0.2.1/8"
            ).split(",")
        ],
        description="CIDRs de proxies confiables para X-Forwarded-For",
    )

    # Email
    email_provider: str = Field(
        default_factory=lambda: os.environ.get("EMAIL_PROVIDER", "smtp"),
        description="Email provider: smtp (Mailpit) o resend",
    )
    email_from: str = Field(
        default_factory=lambda: os.environ.get("EMAIL_FROM", "correo-redactado@example.invalid"),
        description="Dirección remitente de los emails",
    )
    email_smtp_host: str = Field(
        default_factory=lambda: os.environ.get("EMAIL_SMTP_HOST", "localhost"),
        description="Host SMTP (Mailpit en dev)",
    )
    email_smtp_port: int = Field(
        default_factory=lambda: int(os.environ.get("EMAIL_SMTP_PORT", "1025")),
        description="Puerto SMTP (1025 para Mailpit)",
    )
    resend_api_key: str = Field(
        default_factory=lambda: os.environ.get("RESEND_API_KEY", ""),
        description="API key de Resend (solo EMAIL_PROVIDER=resend)",
    )
    frontend_base_url: str = Field(
        default_factory=lambda: os.environ.get("FRONTEND_BASE_URL", "http://localhost:3000"),
        description="URL base del frontend para links en emails",
    )

    # Token expiry
    password_reset_token_expire_minutes: int = Field(
        default=30,
        description="Minutos de validez del token de reset de contraseña",
    )
    email_verification_token_expire_hours: int = Field(
        default=48,
        description="Horas de validez del token de verificación de email",
    )

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret(cls, v: str) -> str:
        """Validar JWT secret key."""
        env = os.environ.get("ENVIRONMENT", "development")
        if env in ("production", "staging"):
            if is_insecure_default(v):
                raise ValueError(
                    "JWT_SECRET_KEY cannot use default value in production. "
                    "Set AUTH_JWT_SECRET_KEY environment variable."
                )
            if len(v) < 32:
                raise ValueError(
                    f"JWT_SECRET_KEY must be at least 32 characters (current: {len(v)})"
                )
        if env == "development" and is_insecure_default(v):
            import warnings
            warnings.warn(
                "Using default JWT secret key. Set AUTH_JWT_SECRET_KEY for production.",
                RuntimeWarning,
                stacklevel=2,
            )
        return v

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, v: str) -> str:
        """Validar algoritmo JWT."""
        if v not in {"HS256", "HS384", "HS512"}:
            raise ValueError(f"jwt_algorithm debe ser HS256/HS384/HS512, recibido: {v!r}")
        return v

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, v: str) -> str:
        """Verificar que no se usen credenciales dev en producción."""
        if os.environ.get("ENVIRONMENT") == "production" and "__REDACTADO_CLAVE_EN_DATABASE_URL__" in v:
            raise ValueError("database_url contiene credenciales de desarrollo en production")
        return v


@lru_cache
def get_settings() -> Settings:
    """Obtener instancia cacheada de settings."""
    return Settings()
