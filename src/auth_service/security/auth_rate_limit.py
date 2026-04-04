"""Rate limiting para endpoints de autenticación.

Previene ataques de fuerza bruta, credential stuffing y enumeración.
Tracking por IP y por email en ventana de tiempo configurable.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import Lock

from fastapi import Request
from structlog import get_logger

logger = get_logger(__name__)


@dataclass
class AttemptTracker:
    """Track authentication attempts for rate limiting."""

    ip_attempts: list[tuple[datetime, bool]] = field(default_factory=list)
    email_attempts: dict[str, list[tuple[datetime, bool]]] = field(
        default_factory=dict
    )
    lock: Lock = field(default_factory=Lock)

    def cleanup_old_attempts(self, window_seconds: int = 900) -> None:
        """Remover intentos fuera de la ventana de tiempo."""
        cutoff = datetime.now(UTC) - timedelta(seconds=window_seconds)

        with self.lock:
            self.ip_attempts = [
                (ts, success)
                for ts, success in self.ip_attempts
                if ts > cutoff
            ]

            for email in list(self.email_attempts.keys()):
                self.email_attempts[email] = [
                    (ts, success)
                    for ts, success in self.email_attempts[email]
                    if ts > cutoff
                ]
                if not self.email_attempts[email]:
                    del self.email_attempts[email]

    def add_attempt(
        self,
        ip_address: str,
        email: str | None,
        success: bool,
    ) -> None:
        """Agregar un intento de autenticación."""
        with self.lock:
            self.ip_attempts.append((datetime.now(UTC), success))

            if email:
                if email not in self.email_attempts:
                    self.email_attempts[email] = []
                self.email_attempts[email].append((datetime.now(UTC), success))

    def get_failed_attempts(
        self,
        ip_address: str | None = None,
        email: str | None = None,
        window_seconds: int = 900,
    ) -> tuple[int, int]:
        """Obtener conteo de intentos fallidos en la ventana.

        Returns:
            Tuple de (ip_failed_count, email_failed_count)
        """
        cutoff = datetime.now(UTC) - timedelta(seconds=window_seconds)

        with self.lock:
            ip_failed = 0
            if ip_address:
                ip_failed = sum(
                    1 for ts, success in self.ip_attempts
                    if ts > cutoff and not success
                )

            email_failed = 0
            if email and email in self.email_attempts:
                email_failed = sum(
                    1 for ts, success in self.email_attempts[email]
                    if ts > cutoff and not success
                )

        return ip_failed, email_failed


class AuthRateLimiter:
    """Rate limiter para endpoints de autenticación.

    Limita intentos fallidos por IP y por email. Graduated backoff con lockout temporal.

    LIMITACIÓN: Estado en memoria del proceso. En multi-worker, cada worker tiene su
    propio contador. TODO: migrar a Redis para soporte multi-worker.
    """

    def __init__(
        self,
        max_attempts_per_ip: int = 10,
        max_attempts_per_email: int = 5,
        window_seconds: int = 900,
        lockout_seconds: int = 3600,
        cleanup_interval: int = 100,
    ) -> None:
        self._max_attempts_per_ip = max_attempts_per_ip
        self._max_attempts_per_email = max_attempts_per_email
        self._window_seconds = window_seconds
        self._lockout_seconds = lockout_seconds
        self._cleanup_interval = cleanup_interval

        self._trackers: defaultdict[str, AttemptTracker] = defaultdict(AttemptTracker)
        self._lock = Lock()
        self._check_count = 0

    def _get_tracker(self, ip_address: str) -> AttemptTracker:
        """Obtener tracker para una IP."""
        if ip_address not in self._trackers:
            self._trackers[ip_address] = AttemptTracker()
        return self._trackers[ip_address]

    def _cleanup_old_data(self) -> None:
        """Limpiar datos viejos periódicamente."""
        for tracker in self._trackers.values():
            tracker.cleanup_old_attempts(self._window_seconds)

        empty_keys = [
            ip for ip, tracker in self._trackers.items()
            if not tracker.ip_attempts and not tracker.email_attempts
        ]
        for key in empty_keys:
            del self._trackers[key]

    def check_rate_limit(
        self,
        request: Request,
        email: str | None = None,
    ) -> tuple[bool, str | None]:
        """Verificar si el request debe ser rate-limited.

        Returns:
            Tuple de (is_allowed, error_message)
        """
        self._check_count += 1

        if self._check_count % self._cleanup_interval == 0:
            self._cleanup_old_data()

        ip_address = self._get_client_ip(request)
        tracker = self._get_tracker(ip_address)

        ip_failed, email_failed = tracker.get_failed_attempts(
            ip_address, email, self._window_seconds
        )

        if ip_failed >= self._max_attempts_per_ip:
            logger.warning("Rate limit exceeded for IP", ip=ip_address, attempts=ip_failed)
            return False, "Too many attempts. Please try again later."

        if email and email_failed >= self._max_attempts_per_email:
            logger.warning("Rate limit exceeded for email", email=email, attempts=email_failed)
            return False, "Account temporarily locked due to too many failed attempts."

        if self._is_locked_out(ip_address, email, tracker):
            logger.warning("Account locked", ip=ip_address, email=email)
            return False, "Account temporarily locked. Please try again later."

        return True, None

    def record_attempt(
        self,
        request: Request,
        email: str | None = None,
        success: bool = True,
    ) -> None:
        """Registrar un intento de autenticación."""
        ip_address = self._get_client_ip(request)
        tracker = self._get_tracker(ip_address)

        tracker.add_attempt(ip_address, email, success)

        if success and email:
            with tracker.lock:
                if email in tracker.email_attempts:
                    cutoff = datetime.now(UTC) - timedelta(seconds=self._window_seconds)
                    tracker.email_attempts[email] = [
                        (ts, s) for ts, s in tracker.email_attempts[email]
                        if ts > cutoff and s
                    ]

    def _is_locked_out(
        self,
        ip_address: str,
        email: str | None,
        tracker: AttemptTracker,
    ) -> bool:
        """Verificar si la IP/email está en lockout temporal."""
        cutoff = datetime.now(UTC) - timedelta(seconds=self._lockout_seconds)

        recent_failures = sum(
            1 for ts, success in tracker.ip_attempts
            if ts > cutoff and not success
        )

        if recent_failures >= self._max_attempts_per_ip:
            return True

        if email and email in tracker.email_attempts:
            email_failures = sum(
                1 for ts, success in tracker.email_attempts[email]
                if ts > cutoff and not success
            )
            if email_failures >= self._max_attempts_per_email:
                return True

        return False

    def _get_client_ip(self, request: Request) -> str:
        """Obtener IP del cliente usando trusted proxy resolution."""
        from auth_service.config import get_settings
        from auth_service.security.trusted_ip import get_trusted_client_ip

        settings = get_settings()
        direct_ip = request.client.host if request.client else "unknown"
        return get_trusted_client_ip(
            direct_ip=direct_ip,
            forwarded_for=request.headers.get("X-Forwarded-For"),
            real_ip=request.headers.get("X-Real-IP"),
            trusted_cidrs=settings.trusted_proxy_cidrs,
        )

    def get_remaining_attempts(
        self,
        request: Request,
        email: str | None = None,
    ) -> tuple[int, int]:
        """Obtener intentos restantes antes del rate limit."""
        ip_address = self._get_client_ip(request)
        tracker = self._get_tracker(ip_address)

        ip_failed, email_failed = tracker.get_failed_attempts(
            ip_address, email, self._window_seconds
        )

        return (
            max(0, self._max_attempts_per_ip - ip_failed),
            max(0, self._max_attempts_per_email - email_failed),
        )

    def clear_ip(self, ip_address: str) -> None:
        """Limpiar datos de rate limit para una IP."""
        with self._lock:
            if ip_address in self._trackers:
                del self._trackers[ip_address]

    def clear_email(self, email: str) -> None:
        """Limpiar datos de rate limit para un email en todas las IPs."""
        with self._lock:
            for tracker in self._trackers.values():
                with tracker.lock:
                    if email in tracker.email_attempts:
                        del tracker.email_attempts[email]


# Global instance
_auth_rate_limiter: AuthRateLimiter | None = None


def get_auth_rate_limiter() -> AuthRateLimiter:
    """Obtener la instancia global del rate limiter, configurada desde settings."""
    global _auth_rate_limiter
    if _auth_rate_limiter is None:
        from auth_service.config import get_settings

        settings = get_settings()
        _auth_rate_limiter = AuthRateLimiter(
            max_attempts_per_ip=settings.auth_rate_limit_max_per_ip,
            max_attempts_per_email=settings.auth_rate_limit_max_per_email,
            window_seconds=settings.auth_rate_limit_window_seconds,
            lockout_seconds=settings.auth_rate_limit_lockout_seconds,
            cleanup_interval=settings.auth_rate_limit_cleanup_interval,
        )
    return _auth_rate_limiter


def set_auth_rate_limiter(limiter: AuthRateLimiter) -> None:
    """Setear la instancia global del rate limiter (para tests)."""
    global _auth_rate_limiter
    _auth_rate_limiter = limiter


__all__ = [
    "AuthRateLimiter",
    "AttemptTracker",
    "get_auth_rate_limiter",
    "set_auth_rate_limiter",
]
