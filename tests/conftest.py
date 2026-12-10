import os
import re

from dotenv import load_dotenv

load_dotenv()

# SAFETY: these tests TRUNCATE tables, so they only ever run against a database
# named in TEST_DATABASE_URL, and that name must contain "test".
_test_url = os.environ.get("TEST_DATABASE_URL", "")
if not _test_url or "test" not in _test_url.rsplit("/", 1)[-1]:
    raise RuntimeError('Set TEST_DATABASE_URL to a database whose name contains "test".')
os.environ["DATABASE_URL"] = _test_url
os.environ["SECRET_KEY"] = "test-secret-key-that-is-at-least-32-characters-long"
os.environ["AUDIT_HMAC_KEY"] = "test-audit-hmac-key-that-is-at-least-32-chars"
os.environ["COOKIE_SECURE"] = "false"  # the test client talks plain http
os.environ["ADMIN_EMAIL"] = ""
os.environ["ADMIN_PASSWORD"] = ""

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.db import engine  # noqa: E402
from app.main import app  # noqa: E402

# Argon2 is deliberately slow. Tests sign up many users, so use the cheapest settings here
# (production code keeps the library defaults).
import app.security as _security  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402

_security._hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
_security._DUMMY_HASH = _security._hasher.hash("not-a-real-password")


@pytest.fixture(scope="session", autouse=True)
def migrated_database():
    """Build the schema with the real Alembic migrations, so they are tested too."""
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    command.upgrade(Config("alembic.ini"), "head")
    yield


@pytest.fixture(autouse=True)
def clean_tables():
    with engine.begin() as conn:
        # The audit table refuses TRUNCATE by design, so the test cleanup switches its triggers off briefly.
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        conn.execute(text("TRUNCATE users, sessions, documents, document_blobs, grants, audit_log CASCADE"))
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    yield


@pytest.fixture
def client():
    with TestClient(app, follow_redirects=False) as c:
        yield c


def csrf_from(client, path: str) -> str:
    """Load a form page and read its hidden CSRF token."""
    html = client.get(path).text
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def signup(client, email="alice@example.com", password="correct horse 9"):
    return client.post(
        "/signup",
        data={"email": email, "password": password, "confirm_password": password, "csrf_token": csrf_from(client, "/signup")},
    )


def login(client, email="alice@example.com", password="correct horse 9"):
    return client.post(
        "/login", data={"email": email, "password": password, "csrf_token": csrf_from(client, "/login")}
    )


def is_logged_in(client) -> bool:
    """A logged-in user gets the documents page; everyone else is redirected to /login."""
    return client.get("/documents").status_code == 200


@pytest.fixture
def make_client():
    """Factory for extra browsers, each with its own cookie jar (so several users can be logged in at once)."""
    opened = []

    def factory() -> TestClient:
        c = TestClient(app, follow_redirects=False)
        c.__enter__()
        opened.append(c)
        return c

    yield factory
    for c in opened:
        c.__exit__(None, None, None)