"""Tests para PasswordService — bcrypt hash/verify."""

import pytest

from auth_service.security.password import PasswordService


class TestPasswordHash:
    """Hash de contraseñas."""

    def test_hash_returns_bcrypt_string(self):
        svc = PasswordService()
        result = svc.hash("mypassword123")
        assert isinstance(result, str)
        assert result.startswith("$2b$")

    def test_hash_different_each_time(self):
        svc = PasswordService()
        h1 = svc.hash("same_password")
        h2 = svc.hash("same_password")
        assert h1 != h2  # Salt aleatorio

    def test_hash_custom_rounds(self):
        svc = PasswordService(rounds=4)
        result = svc.hash("test")
        assert "$2b$04$" in result

    def test_hash_accepts_unicode(self):
        svc = PasswordService()
        result = svc.hash("contraseñañ")
        assert isinstance(result, str)


class TestPasswordVerify:
    """Verificación de contraseñas."""

    def test_verify_correct_password(self):
        svc = PasswordService()
        hashed = svc.hash("mypassword123")
        assert svc.verify("mypassword123", hashed) is True

    def test_verify_incorrect_password(self):
        svc = PasswordService()
        hashed = svc.hash("mypassword123")
        assert svc.verify("__REDACTADO_PASSWORD__", hashed) is False

    def test_verify_empty_password(self):
        svc = PasswordService()
        hashed = svc.hash("nonempty")
        assert svc.verify("", hashed) is False

    def test_verify_malformed_hash_returns_false(self):
        svc = PasswordService()
        assert svc.verify("test", "not-a-hash") is False

    def test_verify_none_hash_raises(self):
        svc = PasswordService()
        # None no tiene .encode(), cae fuera del except (ValueError/TypeError)
        with pytest.raises(AttributeError):
            svc.verify("test", None)


class TestPasswordNeedsRehash:
    """Detección de hashes con rounds bajos."""

    def test_needs_rehash_lower_rounds(self):
        svc_low = PasswordService(rounds=4)
        svc_high = PasswordService(rounds=12)
        hashed = svc_low.hash("test")
        assert svc_high.needs_rehash(hashed) is True

    def test_no_rehash_same_rounds(self):
        svc = PasswordService(rounds=12)
        hashed = svc.hash("test")
        assert svc.needs_rehash(hashed) is False

    def test_needs_rehash_malformed_hash(self):
        svc = PasswordService()
        assert svc.needs_rehash("garbage") is True


class TestGetPasswordService:
    """Singleton."""

    def test_returns_same_instance(self):
        from auth_service.security.password import get_password_service
        a = get_password_service()
        b = get_password_service()
        assert a is b
