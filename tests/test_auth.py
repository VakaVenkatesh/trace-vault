from datetime import timedelta

from sqlalchemy import select, update

from app.db import SessionLocal
from app.main import seed_admin
from app.models import User, UserSession, utcnow
from tests.conftest import csrf_from, login, signup


def test_signup_logs_in_and_stores_only_a_hash(client):
    r = signup(client)
    assert r.status_code == 303
    assert "alice@example.com" in client.get("/").text
    with SessionLocal() as db:
        user = db.execute(select(User)).scalar_one()
        assert user.password_hash.startswith("$argon2")
        assert "correct horse" not in user.password_hash
        assert user.is_admin is False


def test_session_cookie_flags_and_token_stored_hashed(client):
    r = signup(client)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    raw = client.cookies.get("tv_session")
    with SessionLocal() as db:
        stored = db.execute(select(UserSession)).scalar_one()
        assert stored.token_hash != raw and len(stored.token_hash) == 64


def test_weak_passwords_rejected(client):
    for bad in ["short1", "onlyletters", "12345678"]:
        assert signup(client, password=bad).status_code == 400
    with SessionLocal() as db:
        assert db.execute(select(User)).first() is None


def test_duplicate_email_rejected_case_insensitively(client):
    signup(client)
    client.cookies.clear()
    assert signup(client, email="ALICE@example.com").status_code == 400


def test_login_wrong_password_and_unknown_email_give_same_message(client):
    signup(client)
    client.cookies.clear()
    wrong = login(client, password="wrong password 1")
    unknown = login(client, email="nobody@example.com")
    assert wrong.status_code == unknown.status_code == 400
    assert "Incorrect email or password." in wrong.text
    assert "Incorrect email or password." in unknown.text


def test_login_works_with_correct_password(client):
    signup(client)
    client.cookies.clear()
    assert login(client).status_code == 303
    assert "alice@example.com" in client.get("/").text


def test_post_without_csrf_token_is_refused(client):
    r = client.post("/login", data={"email": "a@b.co", "password": "x"})
    assert r.status_code == 403
    r = client.post("/signup", data={"email": "a@b.co", "password": "abcdefg1", "csrf_token": "forged"})
    assert r.status_code == 403


def test_logout_destroys_session_server_side(client):
    signup(client)
    old_cookie = client.cookies.get("tv_session")
    r = client.post("/logout", data={"csrf_token": csrf_from(client, "/")})
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.execute(select(UserSession)).first() is None
    # Replaying the old cookie must not work, even though the browser kept a copy.
    client.cookies.set("tv_session", old_cookie)
    assert "alice@example.com" not in client.get("/").text


def test_absolute_expiry(client):
    signup(client)
    with SessionLocal() as db:
        db.execute(update(UserSession).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    assert "alice@example.com" not in client.get("/").text


def test_idle_timeout(client):
    signup(client)
    with SessionLocal() as db:
        db.execute(update(UserSession).values(last_seen_at=utcnow() - timedelta(hours=2)))
        db.commit()
    assert "alice@example.com" not in client.get("/").text


def test_security_headers_present(client):
    h = client.get("/").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "default-src 'self'" in h["content-security-policy"]


def test_healthz_checks_database(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_admin_seed_is_idempotent_and_never_resets_password(monkeypatch):
    import app.main as main

    from dataclasses import replace

    seeded = replace(main.settings, admin_email="boss@example.com", admin_password="Admin pass 123")
    monkeypatch.setattr(main, "settings", seeded)
    main.seed_admin()
    with SessionLocal() as db:
        first_hash = db.execute(select(User)).scalar_one().password_hash
    main.seed_admin()
    with SessionLocal() as db:
        users = db.execute(select(User)).scalars().all()
        assert len(users) == 1 and users[0].is_admin is True
        assert users[0].password_hash == first_hash
