"""Tests para EmailService — SMTP y Resend backends."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from auth_service.services.email_service import (
    ResendEmailBackend,
    SMTPEmailBackend,
    get_email_service,
)


def _mock_settings(
    provider: str = "smtp",
    smtp_host: str = "localhost",
    smtp_port: int = 1025,
    frontend_url: str = "http://localhost:3000",
    resend_key: str = "",
    email_from: str = "noreply@test.com",
    expire_minutes: int = 30,
):
    s = MagicMock()
    s.email_provider = provider
    s.email_smtp_host = smtp_host
    s.email_smtp_port = smtp_port
    s.frontend_base_url = frontend_url
    s.resend_api_key = resend_key
    s.email_from = email_from
    s.password_reset_token_expire_minutes = expire_minutes
    return s


class TestGetEmailService:
    """Factory de backends."""

    def test_returns_smtp_by_default(self):
        settings = _mock_settings(provider="smtp")
        svc = get_email_service(settings)
        assert isinstance(svc, SMTPEmailBackend)

    def test_returns_resend_when_configured(self):
        settings = _mock_settings(provider="resend", resend_key="re_test")
        svc = get_email_service(settings)
        assert isinstance(svc, ResendEmailBackend)


class TestSMTPBackend:
    """Envío via SMTP (Mailpit)."""

    @pytest.mark.asyncio
    async def test_send_password_reset(self):
        settings = _mock_settings()
        svc = SMTPEmailBackend(settings)
        with patch("auth_service.services.email_service._send_smtp"):
            await svc.send_password_reset("user@test.com", "token123")

    @pytest.mark.asyncio
    async def test_send_email_verification(self):
        settings = _mock_settings()
        svc = SMTPEmailBackend(settings)
        with patch("auth_service.services.email_service._send_smtp"):
            await svc.send_email_verification("user@test.com", "token456")


class TestResendBackend:
    """Envío via Resend API."""

    @pytest.mark.asyncio
    async def test_calls_resend_api(self):
        settings = _mock_settings(provider="resend", resend_key="re_test")
        svc = ResendEmailBackend(settings)

        mock_response = MagicMock()
        mock_response.raise_for_status = MagicMock()

        with patch("auth_service.services.email_service.httpx.AsyncClient") as mock_client:
            client_instance = AsyncMock()
            client_instance.post = AsyncMock(return_value=mock_response)
            client_instance.__aenter__ = AsyncMock(return_value=client_instance)
            client_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = client_instance

            await svc.send_password_reset("user@test.com", "token123")

            client_instance.post.assert_called_once()
            call_kwargs = client_instance.post.call_args
            assert "resend.com" in call_kwargs[0][0]
            assert call_kwargs[1]["json"]["to"] == ["user@test.com"]


class TestEmailTemplates:
    """Templates HTML."""

    @pytest.mark.asyncio
    async def test_password_reset_includes_link(self):
        settings = _mock_settings(frontend_url="https://app.test.com")
        svc = SMTPEmailBackend(settings)
        with patch("auth_service.services.email_service._send_smtp") as mock_send:
            await svc.send_password_reset("correo-redactado@example.invalid", "abc")
            msg = mock_send.call_args[1]["message"]
            # El HTML va como payload del MIME, puede estar base64-encoded
            payloads = list(msg.walk())
            html_part = [p for p in payloads if p.get_content_type() == "text/html"][0]
            html = html_part.get_payload(decode=True).decode("utf-8")
            assert "https://app.test.com/reset-password?token=abc" in html

    @pytest.mark.asyncio
    async def test_verification_includes_link(self):
        settings = _mock_settings(frontend_url="https://app.test.com")
        svc = SMTPEmailBackend(settings)
        with patch("auth_service.services.email_service._send_smtp") as mock_send:
            await svc.send_email_verification("correo-redactado@example.invalid", "xyz")
            msg = mock_send.call_args[1]["message"]
            payloads = list(msg.walk())
            html_part = [p for p in payloads if p.get_content_type() == "text/html"][0]
            html = html_part.get_payload(decode=True).decode("utf-8")
            assert "https://app.test.com/verify-email?token=xyz" in html
