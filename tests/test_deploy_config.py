import re
from pathlib import Path

from sqlalchemy import event

from app.db import engine

ROOT = Path(__file__).resolve().parent.parent


def test_ping_answers_without_touching_the_database(client):
    statements = []

    def record(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        r = client.get("/ping")
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert statements == []


def test_healthz_still_checks_the_database(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_python_version_is_pinned_to_3_12():
    assert (ROOT / ".python-version").read_text().strip() == "3.12"


def test_render_blueprint_runs_migrations_then_the_server_and_checks_ping():
    text = (ROOT / "render.yaml").read_text()
    assert "alembic upgrade head && uvicorn app.main:app" in text
    assert "healthCheckPath: /ping" in text
    assert "plan: free" in text


def test_render_blueprint_contains_no_secrets():
    text = (ROOT / "render.yaml").read_text()
    assert "postgresql://" not in text and "postgres://" not in text
    for secret in ("DATABASE_URL", "ADMIN_EMAIL", "ADMIN_PASSWORD", "AUDIT_HMAC_KEY"):
        assert re.search(rf"key: {secret}\n\s+sync: false", text), secret
    assert re.search(r"key: SECRET_KEY\n\s+generateValue: true", text)
    assert 'key: COOKIE_SECURE\n        value: "true"' in text