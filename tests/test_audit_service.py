"""Tests para AuditService — logging de eventos de auth."""

from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from auth_service.services.audit_service import AuditService


@pytest.fixture
def mock_repo():
    """Repositorio mock con sesión mock."""
    repo = MagicMock()
    repo.log_audit = AsyncMock(return_value=MagicMock())
    repo.session = MagicMock()
    repo.session.flush = AsyncMock()
    return repo


@pytest.fixture
def audit_svc(mock_repo):
    return AuditService(mock_repo)


class TestLogAuthEvent:
    """Logueo de eventos de auth."""

    @pytest.mark.asyncio
    async def test_success_event(self, audit_svc, mock_repo):
        tenant_id = uuid4()
        user_id = uuid4()
        await audit_svc.log_auth_event(
            event_type="login_success",
            tenant_id=tenant_id,
            user_id=user_id,
            success=True,
            ip_address="1.2.3.4",
        )
        mock_repo.log_audit.assert_called_once()
        call_kwargs = mock_repo.log_audit.call_args[1]
        assert call_kwargs["event_type"] == "login_success"
        assert call_kwargs["event_status"] == "success"

    @pytest.mark.asyncio
    async def test_failure_event(self, audit_svc, mock_repo):
        tenant_id = uuid4()
        await audit_svc.log_auth_event(
            event_type="login_failed",
            tenant_id=tenant_id,
            success=False,
            error_message="Bad password",
        )
        call_kwargs = mock_repo.log_audit.call_args[1]
        assert call_kwargs["event_status"] == "failure"

    @pytest.mark.asyncio
    async def test_tenant_id_as_string_no_db_write(self, audit_svc, mock_repo):
        # Si tenant_id es string (no UUID), NO escribe a DB
        await audit_svc.log_auth_event(
            event_type="login_failed",
            tenant_id="default",
            success=False,
        )
        mock_repo.log_audit.assert_not_called()

    @pytest.mark.asyncio
    async def test_db_flush_failure_does_not_raise(self, audit_svc, mock_repo):
        mock_repo.log_audit.side_effect = Exception("DB error")
        # No debe lanzar excepción
        await audit_svc.log_auth_event(
            event_type="login_success",
            tenant_id=uuid4(),
            success=True,
        )

    @pytest.mark.asyncio
    async def test_passes_metadata(self, audit_svc, mock_repo):
        await audit_svc.log_auth_event(
            event_type="register",
            tenant_id=uuid4(),
            user_id=uuid4(),
            success=True,
            email="test@test.com",
        )
        call_kwargs = mock_repo.log_audit.call_args[1]
        assert call_kwargs["metadata"] == {"email": "test@test.com"}

    @pytest.mark.asyncio
    async def test_no_metadata_when_empty(self, audit_svc, mock_repo):
        await audit_svc.log_auth_event(
            event_type="login_success",
            tenant_id=uuid4(),
            success=True,
        )
        call_kwargs = mock_repo.log_audit.call_args[1]
        assert call_kwargs["metadata"] is None

    @pytest.mark.asyncio
    async def test_request_id_passed(self, audit_svc, mock_repo):
        await audit_svc.log_auth_event(
            event_type="login_success",
            tenant_id=uuid4(),
            success=True,
            request_id="req-123",
            correlation_id="corr-456",
        )
        call_kwargs = mock_repo.log_audit.call_args[1]
        assert call_kwargs["request_id"] == "req-123"

    @pytest.mark.asyncio
    async def test_structlog_called_on_success(self, audit_svc, mock_repo):
        with patch("auth_service.services.audit_service.logger") as mock_log:
            await audit_svc.log_auth_event(
                event_type="login_success",
                tenant_id=uuid4(),
                success=True,
            )
            mock_log.info.assert_called_once()

    @pytest.mark.asyncio
    async def test_structlog_warns_on_failure(self, audit_svc, mock_repo):
        with patch("auth_service.services.audit_service.logger") as mock_log:
            await audit_svc.log_auth_event(
                event_type="login_failed",
                tenant_id="default",
                success=False,
                error_message="bad creds",
            )
            mock_log.warning.assert_called_once()
