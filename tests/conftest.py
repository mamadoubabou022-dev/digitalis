import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app import create_app  # noqa: E402
from app.services.ai_adapter import MockAdapter  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(__file__)), "samples")


def sample(name: str) -> str:
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


@pytest.fixture()
def ai():
    return MockAdapter()


@pytest.fixture()
def app(tmp_path, ai):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "t.db"), "SECRET_KEY": "test-secret-test-secret-test-secret",
                       "AI_PROVIDER": "mock", "MAX_CONTENT_LENGTH": 200_000}, ai_adapter=ai)


@pytest.fixture()
def client(app):
    return app.test_client()


def register_and_login(client, email="a@example.org", password="correct-horse-battery"):
    client.post("/api/auth/register", json={"email": email, "password": password})
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    return {"Authorization": "Bearer " + r.get_json()["access_token"]}


@pytest.fixture()
def auth(client):
    return register_and_login(client)
