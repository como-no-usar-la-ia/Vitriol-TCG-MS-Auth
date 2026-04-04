"""Tests para AuthRateLimiter y AttemptTracker."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

from auth_service.security.auth_rate_limit import (
    AttemptTracker,
    AuthRateLimiter,
    set_auth_rate_limiter,
)


def _make_request(ip: str = "1.2.3.4", forwarded: str | None = None) -> MagicMock:
    """Mock request con IP."""
    req = MagicMock()
    req.client = MagicMock()
    req.client.host = ip
    req.headers = {}
    if forwarded:
        req.headers["X-Forwarded-For"] = forwarded
    return req


class TestAttemptTracker:
    """Tracking de intentos por IP y email."""

    def test_add_ip_attempt(self):
        tracker = AttemptTracker()
        tracker.add_attempt("1.2.3.4", None, success=False)
        ip_failed, _ = tracker.get_failed_attempts(ip_address="1.2.3.4")
        assert ip_failed == 1

    def test_add_email_attempt(self):
        tracker = AttemptTracker()
        tracker.add_attempt("1.2.3.4", "user@test.com", success=False)
        _, email_failed = tracker.get_failed_attempts(email="user@test.com")
        assert email_failed == 1

    def test_successful_not_counted_as_failed(self):
        tracker = AttemptTracker()
        tracker.add_attempt("1.2.3.4", None, success=True)
        ip_failed, _ = tracker.get_failed_attempts(ip_address="1.2.3.4")
        assert ip_failed == 0

    def test_cleanup_removes_old_attempts(self):
        tracker = AttemptTracker()
        # Agregar intento viejo manualmente
        old_ts = datetime.now(UTC) - timedelta(hours=1)
        tracker.ip_attempts.append((old_ts, False))
        tracker.cleanup_old_attempts(window_seconds=300)
        assert len(tracker.ip_attempts) == 0

    def test_cleanup_keeps_recent_attempts(self):
        tracker = AttemptTracker()
        tracker.add_attempt("1.2.3.4", None, success=False)
        tracker.cleanup_old_attempts(window_seconds=300)
        ip_failed, _ = tracker.get_failed_attempts(ip_address="1.2.3.4")
        assert ip_failed == 1

    def test_cleanup_removes_empty_email_entries(self):
        tracker = AttemptTracker()
        old_ts = datetime.now(UTC) - timedelta(hours=1)
        tracker.email_attempts["old@test.com"] = [(old_ts, False)]
        tracker.cleanup_old_attempts(window_seconds=300)
        assert "old@test.com" not in tracker.email_attempts


class TestRateLimitCheck:
    """Verificación de rate limit."""

    def test_allows_first_request(self):
        limiter = AuthRateLimiter()
        req = _make_request()
        allowed, error = limiter.check_rate_limit(req)
        assert allowed is True
        assert error is None

    def test_blocks_after_max_ip_failures(self):
        limiter = AuthRateLimiter(max_attempts_per_ip=3)
        req = _make_request()
        for _ in range(3):
            limiter.record_attempt(req, success=False)
        allowed, error = limiter.check_rate_limit(req)
        assert allowed is False
        assert "Too many" in error

    def test_blocks_after_max_email_failures(self):
        limiter = AuthRateLimiter(max_attempts_per_email=2)
        req = _make_request()
        for _ in range(2):
            limiter.record_attempt(req, email="test@x.com", success=False)
        allowed, error = limiter.check_rate_limit(req, email="test@x.com")
        assert allowed is False
        assert "locked" in error.lower()

    def test_success_resets_email_counter(self):
        limiter = AuthRateLimiter(max_attempts_per_email=3)
        req = _make_request()
        # 2 fallos + 1 éxito → debería permitir otro intento
        limiter.record_attempt(req, email="test@x.com", success=False)
        limiter.record_attempt(req, email="test@x.com", success=False)
        limiter.record_attempt(req, email="test@x.com", success=True)
        allowed, _ = limiter.check_rate_limit(req, email="test@x.com")
        assert allowed is True


class TestRateLimitRecordAttempt:
    """Registro de intentos."""

    def test_record_stores_attempt(self):
        limiter = AuthRateLimiter()
        req = _make_request()
        limiter.record_attempt(req, email="correo-redactado@example.invalid", success=False)
        ip_remaining, email_remaining = limiter.get_remaining_attempts(req, email="correo-redactado@example.invalid")
        assert ip_remaining < limiter._max_attempts_per_ip
        assert email_remaining < limiter._max_attempts_per_email


class TestRateLimitClear:
    """Limpieza de rate limit."""

    def test_clear_ip(self):
        limiter = AuthRateLimiter(max_attempts_per_ip=2)
        req = _make_request("5.6.7.8")
        limiter.record_attempt(req, success=False)
        limiter.record_attempt(req, success=False)
        limiter.clear_ip("5.6.7.8")
        allowed, _ = limiter.check_rate_limit(req)
        assert allowed is True

    def test_clear_email(self):
        limiter = AuthRateLimiter(max_attempts_per_email=2)
        req = _make_request()
        limiter.record_attempt(req, email="correo-redactado@example.invalid", success=False)
        limiter.record_attempt(req, email="correo-redactado@example.invalid", success=False)
        limiter.clear_email("correo-redactado@example.invalid")
        allowed, _ = limiter.check_rate_limit(req, email="correo-redactado@example.invalid")
        assert allowed is True


class TestRateLimiterCleanup:
    """Cleanup periódico."""

    def test_triggers_cleanup_at_interval(self):
        limiter = AuthRateLimiter(cleanup_interval=3)
        req = _make_request()
        # Agregar datos viejos manualmente
        old_ts = datetime.now(UTC) - timedelta(hours=2)
        limiter._trackers["1.2.3.4"].ip_attempts.append((old_ts, False))

        # check 3 veces para trigger cleanup
        for _ in range(3):
            limiter.check_rate_limit(req)

        # Los datos viejos deberían haberse limpiado
        ip_failed, _ = limiter._trackers["1.2.3.4"].get_failed_attempts(
            ip_address="1.2.3.4", window_seconds=300
        )
        assert ip_failed == 0


class TestSetAuthRateLimiter:
    """Setter global para tests."""

    def test_set_and_clear(self):
        limiter = AuthRateLimiter()
        set_auth_rate_limiter(limiter)
        from auth_service.security.auth_rate_limit import get_auth_rate_limiter
        assert get_auth_rate_limiter() is limiter
        set_auth_rate_limiter(None)
