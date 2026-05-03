"""SQLAlchemy models for Auth Service tables.

Modelos compartidos (AuthUser, Tenant, UserRole, TokenType) se importan
de mtcg_common. Este módulo contiene los modelos propios del Auth Service.
"""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from mtcg_common.db.models import AuthUser, Base, OutboxEvent, ProcessedEvent  # noqa: F401
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return current UTC datetime (timezone-aware)."""
    return datetime.now(UTC)


class AuthRefreshToken(Base):
    """Refresh tokens for JWT rotation with device tracking.

    Maps to: auth_refresh_token
    """

    __tablename__ = "auth_refresh_token"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth_user.id", ondelete="CASCADE"),
        nullable=False,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), nullable=False
    )

    # Token details
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    device_info: Mapped[str | None] = mapped_column(String(500))
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Token lifecycle
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rotated_to_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("auth_refresh_token.id", ondelete="SET NULL")
    )

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    # Last used tracking
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_ip: Mapped[str | None] = mapped_column(String(45))
    last_used_user_agent: Mapped[str | None] = mapped_column(String(500))

    # Relationships
    user: Mapped["AuthUser"] = relationship(
        "AuthUser", foreign_keys=[user_id]
    )


class AuthOneTimeToken(Base):
    """Tokens de un solo uso para reset de contraseña y verificación de email.

    Maps to: auth_one_time_token
    """

    __tablename__ = "auth_one_time_token"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth_user.id", ondelete="CASCADE"),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    token_type: Mapped[str] = mapped_column(String(50), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    user: Mapped["AuthUser"] = relationship("AuthUser")


class AuthAuditLog(Base):
    """Audit trail for all authentication events.

    Maps to: auth_audit_log
    """

    __tablename__ = "auth_audit_log"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, autoincrement=True
    )
    user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("auth_user.id", ondelete="SET NULL")
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), nullable=False
    )

    # Event details
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    event_status: Mapped[str] = mapped_column(String(20), nullable=False)

    # Request context
    ip_address: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    request_id: Mapped[str | None] = mapped_column(String(100))

    # Additional metadata (event_metadata to avoid conflict with SQLAlchemy)
    event_metadata: Mapped[dict] = mapped_column("metadata", JSONB, default=dict)

    # Timestamp
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    # Relationships
    user: Mapped["AuthUser"] = relationship(
        "AuthUser", foreign_keys=[user_id]
    )
