"""JWT authentication middleware para Auth Service.

Valida Bearer tokens y agrega contexto de usuario al scope ASGI.
No rechaza requests con tokens inválidos — lo manejan los dependencies.

Usa ASGI puro (no BaseHTTPMiddleware) para que request.state se propague
correctamente a los dependencies de FastAPI, incluso con TestClient.
"""

from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from auth_service.security.jwt import get_jwt_service


class JWTAuthMiddleware:
    """Middleware JWT ASGI para Auth Service.

    Valida tokens del header Authorization y setea scope["state"]
    con user_id, tenant_id, email y role. Los endpoints públicos
    (register, login, refresh, etc.) se skippean.

    No rechaza tokens inválidos — los dependencies (get_current_user)
    se encargan de retornar 401 si no hay contexto.
    """

    def __init__(
        self,
        app: ASGIApp,
        skip_paths: list[str] | None = None,
    ) -> None:
        self.app = app
        if skip_paths is None:
            skip_paths = [
                "/health",
                "/docs",
                "/redoc",
                "/openapi.json",
                # Endpoints públicos de auth
                "/api/v1/auth/register",
                "/api/v1/auth/login",
                "/api/v1/auth/refresh",
                "/api/v1/auth/logout",
                "/api/v1/auth/forgot-password",
                "/api/v1/auth/reset-password",
                "/api/v1/auth/verify-email",
                "/api/v1/auth/resend-verification",
            ]
        self.skip_paths = [p if p.startswith("/") else f"/{p}" for p in skip_paths]
        self._jwt_service = get_jwt_service()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        # Skipear paths públicos (exact match para "/", prefix para el resto)
        should_skip = (
            path in ("/",)
            or any(
                path.startswith(skip_path.rstrip("*"))
                for skip_path in self.skip_paths
            )
        )
        if should_skip:
            await self.app(scope, receive, send)
            return

        # Extraer y validar Bearer token
        request = Request(scope, receive)
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.removeprefix("Bearer ").strip()
            if token:
                try:
                    payload = self._jwt_service.validate_access_token(token)
                    if "state" not in scope:
                        scope["state"] = {}
                    scope["state"]["user_id"] = str(payload.user_id)
                    scope["state"]["tenant_id"] = str(payload.tenant_id_uuid)
                    scope["state"]["email"] = payload.email
                    scope["state"]["role"] = payload.role
                except Exception:
                    pass  # Los dependencies manejan el 401

        await self.app(scope, receive, send)
