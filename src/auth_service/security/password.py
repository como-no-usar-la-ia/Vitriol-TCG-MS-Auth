"""Password hashing and verification service."""

import bcrypt


class PasswordService:
    """Service for hashing and verifying passwords using bcrypt.

    Uses bcrypt directly with a work factor of 12.
    """

    DEFAULT_ROUNDS = 12

    def __init__(self, rounds: int = DEFAULT_ROUNDS) -> None:
        """Initialize password service with bcrypt.

        Args:
            rounds: Work factor for bcrypt (default 12). Higher = more secure but slower.
        """
        self._rounds = rounds

    def hash(self, password: str) -> str:
        """Hash a password using bcrypt."""
        salt = bcrypt.gensalt(rounds=self._rounds)
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")

    def verify(self, password: str, hashed_password: str) -> bool:
        """Verify a password against a hashed password (timing-attack resistant)."""
        try:
            return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))
        except (ValueError, TypeError):
            return False

    def needs_rehash(self, hashed_password: str) -> bool:
        """Check if a password hash needs to be rehashed (work factor increased)."""
        try:
            parts = hashed_password.split("$")
            if len(parts) >= 3 and parts[1].startswith("2"):
                try:
                    current_rounds = int(parts[2])
                    return current_rounds < self._rounds
                except ValueError:
                    return True
        except (AttributeError, IndexError):
            pass
        return True


# Global service instance
_password_service: PasswordService | None = None


def get_password_service() -> PasswordService:
    """Get the global password service instance."""
    global _password_service
    if _password_service is None:
        _password_service = PasswordService()
    return _password_service
