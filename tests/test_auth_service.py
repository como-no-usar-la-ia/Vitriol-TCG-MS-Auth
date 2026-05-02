"""Tests para AuthService — lógica de negocio contra PostgreSQL real."""

import time
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.security.jwt import get_jwt_service
from tests.conftest import create_test_user

# Counter + run_id para emails únicos entre tests Y entre runs
_email_counter = 0
_run_id = f"{int(time.time())}{uuid4().hex[:4]}"


def _unique_email() -> str:
    global _email_counter
    _email_counter += 1
    return f"svc{_email_counter}.{_run_id}@test.dev"


@pytest_asyncio.fixture
async def test_user(db_session: AsyncSession):
    """Usuario de test con tenant y email único."""
    email = _unique_email()
    user = await create_test_user(
        db_session,
        email=email,
        password="__REDACTADO_PASSWORD__!",
        is_active=True,
    )
    return user


class TestRegisterUser:
    """Registro de usuarios."""

    @pytest.mark.asyncio
    async def test_register_new_user(self, auth_service, db_session):
        email = _unique_email()
        user = await auth_service.register_user(
            email=email,
            password="__REDACTADO_PASSWORD__!",
            full_name="New User",
        )
        assert user is not None
        assert user.email == email
        assert user.full_name == "New User"
        assert user.password_hash == ""  # Limpiado por seguridad

    @pytest.mark.asyncio
    async def test_register_creates_tenant(self, auth_service, db_session):
        email = _unique_email()
        user = await auth_service.register_user(email=email, password="__REDACTADO_PASSWORD__!")
        assert user.tenant_id is not None

    @pytest.mark.asyncio
    async def test_register_duplicate_email_raises(self, auth_service, db_session):
        from auth_service.services.auth_service import UserAlreadyExistsError
        email = _unique_email()
        await auth_service.register_user(email=email, password="__REDACTADO_PASSWORD__!")
        with pytest.raises(UserAlreadyExistsError):
            await auth_service.register_user(email=email, password="__REDACTADO_PASSWORD__!")

    @pytest.mark.asyncio
    async def test_register_default_role_is_user(self, auth_service, db_session):
        email = _unique_email()
        user = await auth_service.register_user(email=email, password="__REDACTADO_PASSWORD__!")
        assert user.role == "user"


class TestAuthenticateUser:
    """Login de usuarios."""

    @pytest.mark.asyncio
    async def test_authenticate_valid_credentials(self, auth_service, db_session, test_user):
        result = await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_PASSWORD__!",
        )
        assert result.access_token
        assert result.refresh_token
        assert result.token_type == "bearer"

    @pytest.mark.asyncio
    async def test_authenticate_wrong_password(self, auth_service, db_session, test_user):
        from auth_service.services.auth_service import InvalidCredentialsError
        with pytest.raises(InvalidCredentialsError):
            await auth_service.authenticate_user(
                email=test_user.email,
                password="__REDACTADO_PASSWORD__!",
            )

    @pytest.mark.asyncio
    async def test_authenticate_nonexistent_email(self, auth_service, db_session):
        from auth_service.services.auth_service import InvalidCredentialsError
        with pytest.raises(InvalidCredentialsError):
            await auth_service.authenticate_user(
                email=f"ghost{_unique_email()}",
                password="__REDACTADO_PASSWORD__!",
            )

    @pytest.mark.asyncio
    async def test_authenticate_inactive_user(self, auth_service, db_session):
        from auth_service.services.auth_service import UserInactiveError
        email = _unique_email()
        await create_test_user(
            db_session, email=email, is_active=False
        )
        with pytest.raises(UserInactiveError):
            await auth_service.authenticate_user(
                email=email,
                password="__REDACTADO_PASSWORD__!",
            )

    @pytest.mark.asyncio
    async def test_authenticate_creates_refresh_token(self, auth_service, db_session, test_user):
        await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_PASSWORD__!",
            user_agent="test-agent",
        )


class TestRefreshToken:
    """Renovación de tokens."""

    @pytest.mark.asyncio
    async def test_refresh_valid_token(self, auth_service, db_session, test_user):
        token_pair = await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_PASSWORD__!",
        )
        new_pair = await auth_service.refresh_token(
            refresh_token=token_pair.refresh_token,
        )
        assert new_pair.access_token != token_pair.access_token
        assert new_pair.refresh_token != token_pair.refresh_token

    @pytest.mark.asyncio
    async def test_refresh_rotated_token_raises(self, auth_service, db_session, test_user):
        from auth_service.services.auth_service import InvalidTokenError
        token_pair = await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_PASSWORD__!",
        )
        # Primer refresh OK
        await auth_service.refresh_token(refresh_token=token_pair.refresh_token)
        # Segundo refresh con el mismo token → debe fallar (rotación)
        with pytest.raises(InvalidTokenError):
            await auth_service.refresh_token(refresh_token=token_pair.refresh_token)

    @pytest.mark.asyncio
    async def test_refresh_invalid_token_raises(self, auth_service, db_session):
        from auth_service.services.auth_service import InvalidTokenError
        with pytest.raises(InvalidTokenError):
            await auth_service.refresh_token(refresh_token="garbage-token")


class TestRevokeToken:
    """Logout."""

    @pytest.mark.asyncio
    async def test_revoke_valid_token(self, auth_service, db_session, test_user):
        from auth_service.services.auth_service import InvalidTokenError
        token_pair = await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_PASSWORD__!",
        )
        await auth_service.revoke_token(refresh_token=token_pair.refresh_token)
        with pytest.raises(InvalidTokenError):
            await auth_service.refresh_token(refresh_token=token_pair.refresh_token)

    @pytest.mark.asyncio
    async def test_revoke_nonexistent_token_raises(self, auth_service, db_session):
        from auth_service.services.auth_service import InvalidTokenError
        jwt_svc = get_jwt_service()
        refresh = jwt_svc.create_refresh_token(uuid4(), uuid4(), "correo-redactado@example.invalid")
        with pytest.raises(InvalidTokenError):
            await auth_service.revoke_token(refresh_token=refresh)


class TestChangePassword:
    """Cambio de contraseña."""

    @pytest.mark.asyncio
    async def test_change_password_success(self, auth_service, db_session, test_user):
        await auth_service.change_password(
            user_id=test_user.id,
            current_password="__REDACTADO_PASSWORD__!",
            new_password="__REDACTADO_NEW_PASSWORD__!",
        )
        result = await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_NEW_PASSWORD__!",
        )
        assert result.access_token

    @pytest.mark.asyncio
    async def test_change_password_wrong_current(self, auth_service, db_session, test_user):
        from auth_service.services.auth_service import InvalidCredentialsError
        with pytest.raises(InvalidCredentialsError):
            await auth_service.change_password(
                user_id=test_user.id,
                current_password="__REDACTADO_PASSWORD__!",
                new_password="__REDACTADO_NEW_PASSWORD__!",
            )

    @pytest.mark.asyncio
    async def test_change_password_revokes_all_tokens(
        self, auth_service, db_session, test_user
    ):
        from auth_service.services.auth_service import InvalidTokenError
        token_pair = await auth_service.authenticate_user(
            email=test_user.email,
            password="__REDACTADO_PASSWORD__!",
        )
        await auth_service.change_password(
            user_id=test_user.id,
            current_password="__REDACTADO_PASSWORD__!",
            new_password="__REDACTADO_NEW_PASSWORD__!",
        )
        with pytest.raises(InvalidTokenError):
            await auth_service.refresh_token(refresh_token=token_pair.refresh_token)


class TestGetUser:
    """Búsqueda de usuarios."""

    @pytest.mark.asyncio
    async def test_get_user_by_id(self, auth_service, db_session, test_user):
        found = await auth_service.get_user_by_id(test_user.id)
        assert found is not None
        assert found.email == test_user.email

    @pytest.mark.asyncio
    async def test_get_user_by_email(self, auth_service, db_session, test_user):
        found = await auth_service.get_user_by_email(test_user.email)
        assert found is not None

    @pytest.mark.asyncio
    async def test_get_user_cleans_password_hash(self, auth_service, db_session, test_user):
        found = await auth_service.get_user_by_id(test_user.id)
        assert found.password_hash == ""

    @pytest.mark.asyncio
    async def test_get_user_not_found(self, auth_service, db_session):
        found = await auth_service.get_user_by_id(uuid4())
        assert found is None
