"""Shim de re-export hacia `mtcg_common_security`.

`JWTService`, `TokenPayload` y `TokenPair` viven en el paquete compartido.
Este módulo solo expone `get_jwt_service()` que inyecta la config local.

TODO: eliminar este shim cuando los consumers importen directo del paquete
(ver chunk 5E del plan de remediación social).
"""

from mtcg_common_security import (
    JWTService,
    TokenPair,
    TokenPayload,
)

from auth_service.config import get_settings

_jwt_service: JWTService | None = None


def get_jwt_service() -> JWTService:
    """Obtener instancia singleton lazy con config inyectada desde Settings."""
    global _jwt_service
    if _jwt_service is None:
        s = get_settings()
        _jwt_service = JWTService(
            secret_key=s.jwt_secret_key,
            algorithm=s.jwt_algorithm,
            access_token_expire_minutes=s.jwt_access_token_expire_minutes,
            refresh_token_expire_days=s.jwt_refresh_token_expire_days,
        )
    return _jwt_service


__all__ = [
    "JWTService",
    "TokenPair",
    "TokenPayload",
    "get_jwt_service",
]
