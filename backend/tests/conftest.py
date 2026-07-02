import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.services.token_store import token_store
from app.services.user_store import user_store


@pytest.fixture(autouse=True)
def _reset_state():
    """Each test starts with a fresh token store but a stable demo user."""
    token_store.clear()
    yield
    token_store.clear()


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


@pytest.fixture
def demo_credentials():
    from app.core.config import settings
    return {"email": settings.demo_user_email, "password": settings.demo_user_password}


def _csrf_headers(c: TestClient) -> dict:
    return {"X-CSRF-Token": c.cookies.get("csrf_token", "")}


@pytest.fixture
def csrf_headers():
    return _csrf_headers
