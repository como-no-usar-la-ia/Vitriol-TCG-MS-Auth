"""Tests para JWTService — creación, validación y decode de tokens."""

from datetime import timedelta
from uuid import uuid4

import jwt
import pytest
from mtcg_common_security import InvalidTokenError

from auth_service.security.jwt import JWTService, TokenPair, get_jwt_service


@pytest.fixture
def jwt_svc():
    """JWTService con settings de test."""
    return get_jwt_service()


@pytest.fixture
def sample_ids():
    """IDs de ejemplo para tokens."""
    return uuid4(), uuid4()  # user_id, tenant_id


class TestCreateAccessToken:
    """Creación de access tokens."""

    def test_returns_valid_jwt(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(user_id, tenant_id, "test@test.com")
        payload = jwt_svc.decode_token(token)
        assert payload.sub == str(user_id)
        assert payload.tenant_id == str(tenant_id)
        assert payload.email == "test@test.com"
        assert payload.type == "access"

    def test_custom_role(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(user_id, tenant_id, "correo-redactado@example.invalid", role="admin")
        payload = jwt_svc.decode_token(token)
        assert payload.role == "admin"

    def test_custom_expiry(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(
            user_id, tenant_id, "correo-redactado@example.invalid", expires_delta=timedelta(minutes=5)
        )
        payload = jwt_svc.decode_token(token)
        # Debe expirar en ~5 min, no en 60 min (default)
        assert payload.exp - payload.iat <= 310  # 5 min + margen


class TestCreateRefreshToken:
    """Creación de refresh tokens."""

    def test_type_is_refresh(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_refresh_token(user_id, tenant_id, "correo-redactado@example.invalid")
        payload = jwt_svc.decode_token(token)
        assert payload.type == "refresh"

    def test_longer_expiry_than_access(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        access = jwt_svc.create_access_token(user_id, tenant_id, "correo-redactado@example.invalid")
        refresh = jwt_svc.create_refresh_token(user_id, tenant_id, "correo-redactado@example.invalid")
        access_payload = jwt_svc.decode_token(access)
        refresh_payload = jwt_svc.decode_token(refresh)
        assert refresh_payload.exp > access_payload.exp


class TestCreateTokenPair:
    """Creación de pares de tokens."""

    def test_returns_both_tokens(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        pair = jwt_svc.create_token_pair(user_id, tenant_id, "correo-redactado@example.invalid")
        assert isinstance(pair, TokenPair)
        assert pair.access_token
        assert pair.refresh_token
        assert pair.token_type == "bearer"
        assert pair.expires_in > 0

    def test_access_is_access_type(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        pair = jwt_svc.create_token_pair(user_id, tenant_id, "correo-redactado@example.invalid")
        payload = jwt_svc.decode_token(pair.access_token)
        assert payload.type == "access"

    def test_refresh_is_refresh_type(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        pair = jwt_svc.create_token_pair(user_id, tenant_id, "correo-redactado@example.invalid")
        payload = jwt_svc.decode_token(pair.refresh_token)
        assert payload.type == "refresh"


class TestDecodeToken:
    """Decodificación y validación."""

    def test_decode_valid_token(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(user_id, tenant_id, "correo-redactado@example.invalid")
        payload = jwt_svc.decode_token(token)
        assert payload.sub == str(user_id)
        assert payload.email == "correo-redactado@example.invalid"

    def test_decode_tampered_token_raises(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(user_id, tenant_id, "correo-redactado@example.invalid")
        with pytest.raises(InvalidTokenError):
            jwt_svc.decode_token(token + "x")

    def test_decode_wrong_secret_raises(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        # Secret de ≥32 bytes para HS256 (RFC 7518 §3.2) — distinto del settings.
        token = jwt.encode(
            {"sub": str(user_id), "exp": 9999999999},
            "wrong-secret-padded-to-32-bytes-min",
            algorithm="HS256",
        )
        with pytest.raises(InvalidTokenError):
            jwt_svc.decode_token(token)

    def test_decode_expired_token_raises(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(
            user_id, tenant_id, "correo-redactado@example.invalid", expires_delta=timedelta(seconds=-1)
        )
        with pytest.raises(InvalidTokenError):
            jwt_svc.decode_token(token)


class TestValidateAccessToken:
    """Validación específica de access tokens."""

    def test_valid_access(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(user_id, tenant_id, "correo-redactado@example.invalid")
        payload = jwt_svc.validate_access_token(token)
        assert payload.type == "access"

    def test_refresh_token_rejected(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_refresh_token(user_id, tenant_id, "correo-redactado@example.invalid")
        with pytest.raises(InvalidTokenError, match="no es de tipo access"):
            jwt_svc.validate_access_token(token)


class TestValidateRefreshToken:
    """Validación específica de refresh tokens."""

    def test_valid_refresh(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_refresh_token(user_id, tenant_id, "correo-redactado@example.invalid")
        payload = jwt_svc.validate_refresh_token(token)
        assert payload.type == "refresh"

    def test_access_token_rejected(self, jwt_svc, sample_ids):
        user_id, tenant_id = sample_ids
        token = jwt_svc.create_access_token(user_id, tenant_id, "correo-redactado@example.invalid")
        with pytest.raises(InvalidTokenError, match="no es de tipo refresh"):
            jwt_svc.validate_refresh_token(token)


class TestHashToken:
    """Hash SHA256 para storage de tokens."""

    def test_hash_deterministic(self):
        assert JWTService.hash_token("abc") == JWTService.hash_token("abc")

    def test_hash_different_inputs(self):
        assert JWTService.hash_token("abc") != JWTService.hash_token("def")

    def test_hash_is_sha256_hex(self):
        result = JWTService.hash_token("abc")
        assert len(result) == 64  # SHA256 hex string
