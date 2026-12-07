"""Robustness and hardening: odd inputs, body sizes, sessions, throttling, headers."""
from datetime import timedelta

import pytest
from sqlalchemy import select, func

from app.db import SessionLocal
from app.headers import security_headers
from app.models import AuditEntry, Document, Grant, User, UserSession, utcnow
from app.routes import auth as auth_routes
from tests.conftest import csrf_from, login, signup

PASSWORD = "correct horse 9"


def session_count():
    with SessionLocal() as db:
        return db.execute(select(func.count()).select_from(UserSession)).scalar_one()


def entries(action=None):
    with SessionLocal() as db:
        query = select(AuditEntry).order_by(AuditEntry.id)
        if action:
            query = query.where(AuditEntry.action == action)
        return list(db.execute(query).scalars())


# ------------------------------------------------ awkward characters in emails

@pytest.mark.parametrize("bad", ["a\x00b@example.com", "a\x01b@example.com", "a@exam\x00ple.com", "a\x7f@example.com"])
def test_control_characters_in_emails_are_refused_not_crashes(client, bad):
    r = client.post("/login", data={"csrf_token": csrf_from(client, "/login"), "email": bad, "password": PASSWORD})
    assert r.status_code == 400 and "Incorrect email or password." in r.text
    r = client.post("/signup", data={"csrf_token": csrf_from(client, "/signup"), "email": bad, "password": PASSWORD})
    assert r.status_code == 400 and "valid email" in r.text
    with SessionLocal() as db:
        assert db.execute(select(User)).first() is None
    assert all("\x00" not in (e.actor_email or "") for e in entries())


def test_control_character_in_share_email_is_handled_like_an_unknown_user(make_client):
    alice = make_client()
    signup(alice, email="alice@example.com")
    alice.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(alice, "/documents")},
        files={"file": ("a.txt", b"x", "text/plain")},
    )
    with SessionLocal() as db:
        doc = str(db.execute(select(Document.id)).scalar_one())
    r = alice.post(
        f"/documents/{doc}/share",
        data={"csrf_token": csrf_from(alice, "/documents"), "email": "bob\x00@example.com", "level": "view"},
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.execute(select(Grant)).first() is None
    assert "outcome=no_such_user" in entries("share")[-1].detail


# ------------------------------------------------ request body size on every route

def test_oversized_bodies_are_refused_on_ordinary_routes_with_security_headers(client):
    big = "x" * (100 * 1024)
    r = client.post("/login", data={"csrf_token": "t", "email": "a@b.co", "password": big})
    assert r.status_code == 413
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    r = client.post("/documents/00000000-0000-0000-0000-000000000000/share", data={"email": big})
    assert r.status_code == 413
    r = client.post("/signup", data={"email": big})
    assert r.status_code == 413


def test_a_normal_upload_is_still_allowed_the_larger_limit(client):
    signup(client)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(client, "/documents")},
        files={"file": ("big.bin", b"a" * (5 * 1024 * 1024), "application/octet-stream")},
    )
    assert r.status_code == 303


# ------------------------------------------------ sessions

def test_logging_in_again_ends_the_session_the_browser_already_held(client):
    signup(client)
    old = client.cookies.get("tv_session")
    r = client.post(
        "/login", data={"csrf_token": csrf_from(client, "/documents"), "email": "alice@example.com", "password": PASSWORD}
    )
    assert r.status_code == 303
    assert client.cookies.get("tv_session") != old
    assert session_count() == 1
    client.cookies.set("tv_session", old)
    assert client.get("/documents").status_code == 303  # the old token no longer works


def test_signup_while_holding_a_session_ends_that_session(client):
    signup(client, email="alice@example.com")
    client.post(
        "/signup",
        data={"csrf_token": csrf_from(client, "/documents"), "email": "bob@example.com", "password": PASSWORD},
    )
    assert session_count() == 1


def test_session_fixation_a_cookie_chosen_by_the_attacker_is_never_adopted(make_client):
    victim = make_client()
    victim.cookies.set("tv_session", "attacker-chosen-value", domain="testserver.local", path="/")
    signup(victim, email="victim@example.com")
    assert victim.cookies.get("tv_session") != "attacker-chosen-value"
    attacker = make_client()
    attacker.cookies.set("tv_session", "attacker-chosen-value", domain="testserver.local", path="/")
    assert attacker.get("/documents").status_code == 303  # not logged in


def test_signup_cannot_create_an_admin_by_adding_form_fields(client):
    client.post(
        "/signup",
        data={
            "csrf_token": csrf_from(client, "/signup"),
            "email": "sneaky@example.com",
            "password": PASSWORD,
            "is_admin": "true",
            "admin": "1",
            "role": "admin",
        },
    )
    with SessionLocal() as db:
        assert db.execute(select(User.is_admin)).scalar_one() is False


@pytest.mark.parametrize("extra", [{"next": "https://evil.example"}, {"redirect": "//evil.example"}, {"return_to": "https://evil.example/x"}])
def test_auth_redirects_only_go_to_fixed_internal_paths(make_client, extra):
    c = make_client()
    r = c.post("/signup?next=https://evil.example", data={"csrf_token": csrf_from(c, "/signup"), "email": "a@example.com", "password": PASSWORD, **extra})
    assert r.headers["location"] == "/"
    r = c.post("/logout?next=https://evil.example", data={"csrf_token": csrf_from(c, "/documents"), **extra})
    assert r.headers["location"] == "/"
    r = c.post("/login?next=https://evil.example", data={"csrf_token": csrf_from(c, "/login"), "email": "a@example.com", "password": PASSWORD, **extra})
    assert r.headers["location"] == "/"


# ------------------------------------------------ revoke shows who was revoked

def test_revoke_entry_names_the_person_in_the_audit_page(make_client):
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")
    signup(bob, email="bob@example.com")
    alice.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(alice, "/documents")},
        files={"file": ("a.txt", b"x", "text/plain")},
    )
    with SessionLocal() as db:
        doc = str(db.execute(select(Document.id)).scalar_one())
        bob_id = str(db.execute(select(User.id).where(User.email == "bob@example.com")).scalar_one())
    token = csrf_from(alice, "/documents")
    alice.post(f"/documents/{doc}/share", data={"csrf_token": token, "email": "bob@example.com", "level": "view"})
    alice.post(f"/documents/{doc}/revoke", data={"csrf_token": token, "user_id": bob_id})
    assert "outcome=revoked target=bob@example.com" in alice.get(f"/documents/{doc}/audit").text


# ------------------------------------------------ login throttle

def attempt(client, email="alice@example.com", password="wrong password 1"):
    client.cookies.clear()
    return client.post("/login", data={"csrf_token": csrf_from(client, "/login"), "email": email, "password": password})


def test_ten_failed_logins_lock_that_account_for_a_while(make_client):
    victim, attacker = make_client(), make_client()
    signup(victim, email="alice@example.com")
    for _ in range(10):
        assert attempt(attacker).status_code == 400
    before = len(entries())
    blocked = attempt(attacker, password=PASSWORD)  # even the right password is refused during the lock
    assert blocked.status_code == 429 and "Too many failed login attempts" in blocked.text
    assert blocked.headers["retry-after"] == "900"
    assert len(entries()) == before  # blocked attempts add nothing to the log
    with SessionLocal() as db:
        # no session was created by the blocked attempt
        assert db.execute(select(func.count()).select_from(UserSession)).scalar_one() == 1  # only the signup session


def test_other_accounts_are_not_affected_by_someone_elses_lock(make_client):
    c = make_client()
    signup(c, email="alice@example.com")
    c.cookies.clear()
    signup(c, email="bob@example.com")
    c.cookies.clear()
    for _ in range(10):
        attempt(c, email="alice@example.com")
    assert attempt(c, email="alice@example.com", password=PASSWORD).status_code == 429
    assert attempt(c, email="bob@example.com", password=PASSWORD).status_code == 303


def test_unknown_emails_are_throttled_the_same_way(make_client):
    c = make_client()
    for _ in range(10):
        assert attempt(c, email="ghost@example.com").status_code == 400
    assert attempt(c, email="ghost@example.com").status_code == 429


def test_a_successful_login_resets_the_count(make_client):
    c = make_client()
    signup(c, email="alice@example.com")
    for _ in range(9):
        attempt(c)
    assert attempt(c, password=PASSWORD).status_code == 303  # success
    for _ in range(9):
        assert attempt(c).status_code == 400  # nine more failures are still allowed


def test_the_lock_expires_after_fifteen_minutes(make_client, monkeypatch):
    c = make_client()
    signup(c, email="alice@example.com")
    for _ in range(10):
        attempt(c)
    assert attempt(c, password=PASSWORD).status_code == 429
    later = utcnow() + timedelta(minutes=16)
    monkeypatch.setattr(auth_routes, "utcnow", lambda: later)
    assert attempt(c, password=PASSWORD).status_code == 303


# ------------------------------------------------ headers

def test_hsts_is_sent_only_when_the_site_is_served_over_https():
    assert "strict-transport-security" not in {k.lower() for k in security_headers(False)}
    assert security_headers(True)["Strict-Transport-Security"] == "max-age=31536000"


def test_every_response_carries_the_permissions_policy_and_frame_protection(client):
    h = client.get("/").headers
    assert "camera=()" in h["permissions-policy"]
    assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
    assert "strict-transport-security" not in h  # tests run over plain http
