"""Tests para los 13 endpoints de auth via TestClient contra DB real."""

import asyncio
import time
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from auth_service.security.jwt import get_jwt_service
from tests.conftest import create_test_user

# ── Helpers ──────────────────────────────────────────────────────────

_run_id = f"{int(time.time())}{uuid4().hex[:4]}"
_email_counter = 0


def _unique_email(tag: str = "api") -> str:
    """Email único por test run para evitar colisiones en DB compartida."""
    global _email_counter
    _email_counter += 1
    return f"{tag}{_email_counter}.{_run_id}@test.dev"


def _auth_header(user_id, tenant_id, email="test@test.com", role="user"):
    """Crear header Authorization con JWT válido."""
    jwt_svc = get_jwt_service()
    token = jwt_svc.create_access_token(user_id, tenant_id, email, role)
    return {"Authorization": f"Bearer {token}"}


# ── POST /register ───────────────────────────────────────────────────


class TestRegister:
    """Registro de usuarios."""

    def test_register_success(self, client, rate_limiter):
        email = _unique_email("reg")
        resp = client.post("/api/v1/auth/register", json={
            "email": email,
            "password": "__REDACTADO_PASSWORD__!",
            "full_name": "API Test",
        })
        assert resp.status_code == 201
        data = resp.json()
        assert data["email"] == email
        assert data["full_name"] == "API Test"
        assert "id" in data

    def test_register_duplicate_email_409(self, client, rate_limiter, db_session):
        email = _unique_email("dup")
        asyncio.get_event_loop().run_until_complete(
            create_test_user(db_session, email=email)
        )
        resp = client.post("/api/v1/auth/register", json={
            "email": email,
            "password": "__REDACTADO_PASSWORD__!",
        })
        assert resp.status_code == 409

    def test_register_invalid_email_422(self, client, rate_limiter):
        resp = client.post("/api/v1/auth/register", json={
            "email": "not-an-email",
            "password": "__REDACTADO_PASSWORD__!",
        })
        assert resp.status_code == 422

    def test_register_weak_password_422(self, client, rate_limiter):
        resp = client.post("/api/v1/auth/register", json={
            "email": _unique_email("__REDACTADO_PASSWORD__"),
            "password": "123",
        })
        assert resp.status_code == 422


# ── POST /login ──────────────────────────────────────────────────────


class TestLogin:
    """Login de usuarios."""

    def test_login_success(self, client, rate_limiter, db_session):
        email = _unique_email("login")
        asyncio.get_event_loop().run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__!")
        )
        resp = client.post("/api/v1/auth/login", json={
            "email": email,
            "password": "__REDACTADO_PASSWORD__!",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data

    def test_login_wrong_password_401(self, client, rate_limiter, db_session):
        email = _unique_email("wrong")
        asyncio.get_event_loop().run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__!")
        )
        resp = client.post("/api/v1/auth/login", json={
            "email": email,
            "password": "__REDACTADO_PASSWORD__!",
        })
        assert resp.status_code == 401

    def test_login_nonexistent_user_401(self, client, rate_limiter):
        resp = client.post("/api/v1/auth/login", json={
            "email": "correo-redactado@example.invalid",
            "password": "__REDACTADO_PASSWORD__!",
        })
        assert resp.status_code == 401


# ── POST /refresh ────────────────────────────────────────────────────


class TestRefresh:
    """Renovación de tokens."""

    def test_refresh_success(self, client, rate_limiter, db_session):
        email = _unique_email("refresh")
        loop = asyncio.get_event_loop()
        loop.run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__!")
        )
        login_resp = client.post("/api/v1/auth/login", json={
            "email": email,
            "password": "__REDACTADO_PASSWORD__!",
        })
        refresh_token = login_resp.json()["refresh_token"]

        resp = client.post("/api/v1/auth/refresh", json={
            "refresh_token": refresh_token,
        })
        assert resp.status_code == 200
        assert "access_token" in resp.json()

    def test_refresh_invalid_token_401(self, client):
        resp = client.post("/api/v1/auth/refresh", json={
            "refresh_token": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__",
        })
        assert resp.status_code == 401


# ── POST /logout ─────────────────────────────────────────────────────


class TestLogout:
    """Logout."""

    def test_logout_success(self, client, rate_limiter, db_session):
        email = _unique_email("logout")
        loop = asyncio.get_event_loop()
        loop.run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__")
        )
        login_resp = client.post("/api/v1/auth/login", json={
            "email": email,
            "password": "__REDACTADO_PASSWORD__",
        })
        refresh_token = login_resp.json()["refresh_token"]

        resp = client.post("/api/v1/auth/logout", json={
            "refresh_token": refresh_token,
        })
        assert resp.status_code == 204


# ── POST /change-password ────────────────────────────────────────────


class TestChangePassword:
    """Cambio de contraseña."""

    def test_change_password_success(self, client, db_session):
        email = _unique_email("chpwd")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__!")
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.post("/api/v1/auth/change-password", json={
            "current_password": "__REDACTADO_PASSWORD__!",
            "new_password": "__REDACTADO_NEW_PASSWORD__!",
        }, headers=headers)
        assert resp.status_code == 204

    def test_change_password_wrong_current_400(self, client, db_session):
        email = _unique_email("chpwd2")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__!")
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.post("/api/v1/auth/change-password", json={
            "current_password": "__REDACTADO_PASSWORD__!",
            "new_password": "__REDACTADO_NEW_PASSWORD__!",
        }, headers=headers)
        assert resp.status_code == 400

    def test_change_password_no_auth_401(self, client):
        resp = client.post("/api/v1/auth/change-password", json={
            "current_password": "x",
            "new_password": "__REDACTADO_NEW_PASSWORD__!",
        })
        assert resp.status_code == 401


# ── GET /me ──────────────────────────────────────────────────────────


class TestGetMe:
    """Perfil del usuario autenticado."""

    def test_me_success(self, client, db_session):
        email = _unique_email("me")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email, full_name="Me User")
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.get("/api/v1/auth/me", headers=headers)
        assert resp.status_code == 200
        assert resp.json()["email"] == email
        assert resp.json()["full_name"] == "Me User"

    def test_me_no_auth_401(self, client):
        resp = client.get("/api/v1/auth/me")
        assert resp.status_code == 401


# ── PUT /profile ─────────────────────────────────────────────────────


class TestUpdateProfile:
    """Actualización de perfil."""

    def test_update_full_name(self, client, db_session):
        email = _unique_email("prof")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email)
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.put("/api/v1/auth/profile", json={
            "full_name": "Updated Name",
        }, headers=headers)
        assert resp.status_code == 200
        assert resp.json()["full_name"] == "Updated Name"

    def test_update_avatar_id(self, client, db_session):
        email = _unique_email("avatar")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email)
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.put("/api/v1/auth/profile", json={
            "avatar_id": "mercury",
        }, headers=headers)
        assert resp.status_code == 200
        assert resp.json()["avatar_id"] == "mercury"

    def test_update_invalid_avatar_422(self, client, db_session):
        email = _unique_email("badavatar")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email)
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.put("/api/v1/auth/profile", json={
            "avatar_id": "nonexistent",
        }, headers=headers)
        assert resp.status_code == 422

    def test_update_no_auth_401(self, client):
        resp = client.put("/api/v1/auth/profile", json={"full_name": "X"})
        assert resp.status_code == 401


# ── POST /forgot-password ────────────────────────────────────────────


class TestForgotPassword:
    """Solicitud de reset de contraseña."""

    def test_always_returns_202(self, client, rate_limiter):
        resp = client.post("/api/v1/auth/forgot-password", json={
            "email": "correo-redactado@example.invalid",
        })
        assert resp.status_code == 202

    def test_existing_user_sends_email(self, client, rate_limiter, db_session):
        email = _unique_email("forgot")
        loop = asyncio.get_event_loop()
        loop.run_until_complete(
            create_test_user(db_session, email=email, password="__REDACTADO_PASSWORD__!")
        )
        with patch("auth_service.api.routes.auth.get_email_service") as mock_email:
            mock_svc = AsyncMock()
            mock_email.return_value = mock_svc
            resp = client.post("/api/v1/auth/forgot-password", json={
                "email": email,
            })
            assert resp.status_code == 202
            mock_svc.send_password_reset.assert_called_once()


# ── POST /reset-password ─────────────────────────────────────────────


class TestResetPassword:
    """Reset con token."""

    def test_invalid_token_400(self, client):
        resp = client.post("/api/v1/auth/reset-password", json={
            "token": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__",
            "new_password": "__REDACTADO_NEW_PASSWORD__!",
        })
        assert resp.status_code == 400


# ── POST /verify-email ───────────────────────────────────────────────


class TestVerifyEmail:
    """Verificación de email."""

    def test_invalid_token_400(self, client):
        resp = client.post("/api/v1/auth/verify-email", json={
            "token": "__REDACTADO_AUTHORIZATION_DE_MICROSERVICES_BFF__",
        })
        assert resp.status_code == 400


# ── POST /resend-verification ────────────────────────────────────────


class TestResendVerification:
    """Reenvío de verificación."""

    def test_always_returns_202(self, client, rate_limiter):
        resp = client.post("/api/v1/auth/resend-verification", json={
            "email": "correo-redactado@example.invalid",
        })
        assert resp.status_code == 202


# ── GET /devices ─────────────────────────────────────────────────────


class TestListDevices:
    """Listar sesiones activas."""

    def test_devices_empty(self, client, db_session):
        email = _unique_email("devices")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email)
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        resp = client.get("/api/v1/auth/devices", headers=headers)
        assert resp.status_code == 200
        assert resp.json() == []

    def test_devices_no_auth_401(self, client):
        resp = client.get("/api/v1/auth/devices")
        assert resp.status_code == 401


# ── DELETE /devices/{device_id} ──────────────────────────────────────


class TestRevokeDevice:
    """Revocar sesión específica."""

    def test_revoke_nonexistent_device_404(self, client, db_session):
        email = _unique_email("revoke")
        loop = asyncio.get_event_loop()
        user = loop.run_until_complete(
            create_test_user(db_session, email=email)
        )
        headers = _auth_header(user.user_id, user.tenant_id)
        fake_id = str(uuid4())
        resp = client.delete(f"/api/v1/auth/devices/{fake_id}", headers=headers)
        assert resp.status_code == 404

    def test_revoke_no_auth_401(self, client):
        resp = client.delete(f"/api/v1/auth/devices/{uuid4()}")
        assert resp.status_code == 401


# ── Health check ─────────────────────────────────────────────────────


class TestHealth:
    """Health endpoint."""

    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "healthy"

    def test_root(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert resp.json()["service"] == "auth-service"
