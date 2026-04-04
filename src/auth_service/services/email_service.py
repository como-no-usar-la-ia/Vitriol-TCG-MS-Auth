"""Servicio de envío de emails con soporte para SMTP (Mailpit) y Resend.

Selección de backend via config:
  EMAIL_PROVIDER=smtp   → SMTPEmailBackend (Mailpit en dev, cualquier SMTP en prod)
  EMAIL_PROVIDER=resend → ResendEmailBackend (API de Resend)
"""

import asyncio
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import httpx

from auth_service.config import Settings


class EmailService:
    """Interfaz base para envío de emails."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def send_password_reset(self, to_email: str, token: str) -> None:
        """Envía email con link para resetear contraseña."""
        reset_url = f"{self._settings.frontend_base_url}/reset-password?token={token}"
        subject = "Restablecer contraseña — Vitriol TCG"
        html = _render_password_reset(reset_url, self._settings.password_reset_token_expire_minutes)
        await self._send(to_email=to_email, subject=subject, html=html)

    async def send_email_verification(self, to_email: str, token: str) -> None:
        """Envía email con link para verificar cuenta."""
        verify_url = f"{self._settings.frontend_base_url}/verify-email?token={token}"
        subject = "Verificá tu cuenta — Vitriol TCG"
        html = _render_email_verification(verify_url)
        await self._send(to_email=to_email, subject=subject, html=html)

    async def _send(self, to_email: str, subject: str, html: str) -> None:
        raise NotImplementedError


class SMTPEmailBackend(EmailService):
    """Backend SMTP usando smtplib de stdlib. Funciona con Mailpit en dev."""

    async def _send(self, to_email: str, subject: str, html: str) -> None:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = self._settings.email_from
        msg["To"] = to_email
        msg.attach(MIMEText(html, "html", "utf-8"))

        # Ejecutar SMTP sincrónico en thread pool para no bloquear el event loop
        await asyncio.to_thread(
            _send_smtp,
            host=self._settings.email_smtp_host,
            port=self._settings.email_smtp_port,
            message=msg,
        )


class ResendEmailBackend(EmailService):
    """Backend Resend via HTTP API. Para producción."""

    async def _send(self, to_email: str, subject: str, html: str) -> None:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {self._settings.resend_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": self._settings.email_from,
                    "to": [to_email],
                    "subject": subject,
                    "html": html,
                },
                timeout=10.0,
            )
            response.raise_for_status()


def _send_smtp(host: str, port: int, message: MIMEMultipart) -> None:
    """Envío SMTP sincrónico (se ejecuta en thread pool)."""
    with smtplib.SMTP(host, port) as server:
        server.sendmail(
            from_addr=message["From"],
            to_addrs=[message["To"]],
            msg=message.as_string(),
        )


def get_email_service(settings: Settings) -> EmailService:
    """Factory que retorna el backend correcto según la configuración."""
    if settings.email_provider == "resend":
        return ResendEmailBackend(settings)
    return SMTPEmailBackend(settings)


# ============================================================================
# Templates HTML
# ============================================================================


def _render_password_reset(reset_url: str, expire_minutes: int) -> str:
    return f"""<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family:sans-serif;background:#0f0f0f;color:#e0e0e0;margin:0;padding:32px">
  <div style="max-width:480px;margin:0 auto;background:#1a1a1a;border-radius:12px;padding:40px">
    <h1 style="color:#c084fc;margin:0 0 8px">Vitriol TCG</h1>
    <p style="color:#9ca3af;margin:0 0 32px;font-size:14px">Gestor de Colecciones TCG</p>
    <h2 style="font-size:20px;margin:0 0 16px">Restablecer contraseña</h2>
    <p style="color:#d1d5db;line-height:1.6;margin:0 0 24px">
      Recibimos una solicitud para restablecer la contraseña de tu cuenta.
      El link es válido por <strong>{expire_minutes} minutos</strong>.
    </p>
    <a href="{reset_url}"
       style="display:inline-block;background:#c084fc;color:#000;font-weight:700;
              padding:14px 28px;border-radius:8px;text-decoration:none;font-size:15px">
      Restablecer contraseña
    </a>
    <p style="color:#6b7280;font-size:12px;margin:32px 0 0;line-height:1.6">
      Si no solicitaste esto, podés ignorar este email. Tu contraseña no cambiará.<br>
      O copiá este link: <a href="{reset_url}" style="color:#a855f7">{reset_url}</a>
    </p>
  </div>
</body>
</html>"""


def _render_email_verification(verify_url: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family:sans-serif;background:#0f0f0f;color:#e0e0e0;margin:0;padding:32px">
  <div style="max-width:480px;margin:0 auto;background:#1a1a1a;border-radius:12px;padding:40px">
    <h1 style="color:#c084fc;margin:0 0 8px">Vitriol TCG</h1>
    <p style="color:#9ca3af;margin:0 0 32px;font-size:14px">Gestor de Colecciones TCG</p>
    <h2 style="font-size:20px;margin:0 0 16px">Verificá tu cuenta</h2>
    <p style="color:#d1d5db;line-height:1.6;margin:0 0 24px">
      ¡Bienvenido al laboratorio! Hacé click para activar tu cuenta.
    </p>
    <a href="{verify_url}"
       style="display:inline-block;background:#c084fc;color:#000;font-weight:700;
              padding:14px 28px;border-radius:8px;text-decoration:none;font-size:15px">
      Verificar cuenta
    </a>
    <p style="color:#6b7280;font-size:12px;margin:32px 0 0;line-height:1.6">
      O copiá este link: <a href="{verify_url}" style="color:#a855f7">{verify_url}</a>
    </p>
  </div>
</body>
</html>"""
