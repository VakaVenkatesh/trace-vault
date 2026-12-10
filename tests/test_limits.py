"""Rate limits (progressive login backoff, sharing, refused requests, signups) and probe logging."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import audit, throttle
from app.db import SessionLocal
from app.models import AuditEntry, Document, utcnow as real_utcnow
from tests.conftest import csrf_from, signup

PASSWORD = "correct horse 9"


class Clock:
    """Moves 'now' forward for the limits and for the audit log together, so a wait can be tested without sleeping."""

    def __init__(self, monkeypatch):
        self.offset = timedelta(0)
        monkeypatch.setattr(throttle, "utcnow", lambda: real_utcnow() + self.offset)
        monkeypatch.setattr(audit, "utcnow", lambda: real_utcnow() + self.offset)

    def advance(self, seconds):
        self.offset += timedelta(seconds=seconds)


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def entries(action=None):
    with SessionLocal() as db:
        query = select(AuditEntry).order_by(AuditEntry.id)
        if action:
            query = query.where(AuditEntry.action == action)
        return list(db.execute(query).scalars())


def attempt(client, email="alice@example.com", password="wrong password 1"):
    client.cookies.clear()
    return client.post("/login", data={"csrf_token": csrf_from(client, "/login"), "email": email, "password": password})


def retry_after(response):
    return int(response.headers["retry-after"])


# ------------------------------------------------ the documented values

def test_limit_values_are_as_documented():
    assert throttle.LOGIN_TIERS == ((10, 900), (8, 300), (5, 30))
    assert throttle.SHARE_LIMIT == 60 and throttle.DENIED_LIMIT == 60 and throttle.SIGNUP_LIMIT == 30
    assert throttle.PROBE_LOG_CAP == 20


# ------------------------------------------------ progressive login backoff

def test_login_backoff_gets_longer_with_each_tier(make_client, clock):
    victim, attacker = make_client(), make_client()
    signup(victim, email="alice@example.com")
    for _ in range(5):  # four free failures, the fifth starts the first wait
        assert attempt(attacker).status_code == 400
    before = len(entries())
    blocked = attempt(attacker, password=PASSWORD)  # even the right password waits
    assert blocked.status_code == 429 and 1 <= retry_after(blocked) <= 30
    assert "Try again in about" in blocked.text
    assert len(entries()) == before  # blocked attempts are not written to the log

    clock.advance(31)  # first wait is over
    assert attempt(attacker).status_code == 400  # failure 6
    assert attempt(attacker).status_code == 429
    clock.advance(31)
    assert attempt(attacker).status_code == 400  # failure 7
    clock.advance(31)
    assert attempt(attacker).status_code == 400  # failure 8, now the 5-minute tier
    wait = retry_after(attempt(attacker))
    assert 30 < wait <= 300
    clock.advance(301)
    assert attempt(attacker).status_code == 400  # failure 9
    clock.advance(301)
    assert attempt(attacker).status_code == 400  # failure 10, now the 15-minute tier
    wait = retry_after(attempt(attacker))
    assert 300 < wait <= 900
    clock.advance(901)
    assert attempt(attacker, password=PASSWORD).status_code == 303  # the right password works once the wait is over


def test_a_successful_login_resets_the_count(make_client, clock):
    c = make_client()
    signup(c, email="alice@example.com")
    for _ in range(4):
        assert attempt(c).status_code == 400
    assert attempt(c, password=PASSWORD).status_code == 303
    for _ in range(4):
        assert attempt(c).status_code == 400  # four more failures are free again


def test_other_accounts_are_not_affected(make_client, clock):
    c = make_client()
    signup(c, email="alice@example.com")
    c.cookies.clear()
    signup(c, email="bob@example.com")
    for _ in range(5):
        attempt(c, email="alice@example.com")
    assert attempt(c, email="alice@example.com", password=PASSWORD).status_code == 429
    assert attempt(c, email="bob@example.com", password=PASSWORD).status_code == 303


def test_unknown_emails_are_throttled_the_same_way(make_client, clock):
    c = make_client()
    for _ in range(5):
        assert attempt(c, email="ghost@example.com").status_code == 400
    assert attempt(c, email="ghost@example.com").status_code == 429


def test_the_wait_page_carries_security_headers(make_client, clock):
    c = make_client()
    for _ in range(5):
        attempt(c, email="ghost@example.com")
    r = attempt(c, email="ghost@example.com")
    assert r.status_code == 429 and r.headers["x-content-type-options"] == "nosniff"


# ------------------------------------------------ sharing limit

def test_sharing_is_limited_per_user_and_noted_once(make_client, clock, monkeypatch):
    monkeypatch.setattr(throttle, "SHARE_LIMIT", 3)
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")
    signup(bob, email="bob@example.com")
    alice.post("/documents/upload", data={"csrf_token": csrf_from(alice, "/documents")}, files={"file": ("a.txt", b"x", "text/plain")})
    with SessionLocal() as db:
        doc = str(db.execute(select(Document.id)).scalar_one())
    token = csrf_from(alice, "/documents")
    share = lambda: alice.post(f"/documents/{doc}/share", data={"csrf_token": token, "email": "bob@example.com", "level": "view"})
    assert [share().status_code for _ in range(3)] == [303, 303, 303]
    first, second = share(), share()
    assert first.status_code == second.status_code == 429 and retry_after(first) > 0
    assert len(entries("share")) == 3  # blocked shares add nothing
    assert len(entries("rate_limited")) == 1 and "kind=share" in entries("rate_limited")[0].detail  # noted once
    # bob is unaffected, alice is free again an hour later
    bob_doc = bob.post("/documents/upload", data={"csrf_token": csrf_from(bob, "/documents")}, files={"file": ("b.txt", b"y", "text/plain")})
    assert bob_doc.status_code == 303
    clock.advance(3601)
    assert share().status_code == 303


# ------------------------------------------------ refused requests

def test_refused_requests_stop_being_recorded_after_the_limit(make_client, clock, monkeypatch):
    monkeypatch.setattr(throttle, "DENIED_LIMIT", 4)
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")
    signup(bob, email="bob@example.com")
    alice.post("/documents/upload", data={"csrf_token": csrf_from(alice, "/documents")}, files={"file": ("a.txt", b"x", "text/plain")})
    with SessionLocal() as db:
        doc = str(db.execute(select(Document.id)).scalar_one())
    assert [bob.get(f"/documents/{doc}/download").status_code for _ in range(4)] == [404] * 4
    over = bob.get(f"/documents/{doc}/download")
    assert over.status_code == 429 and retry_after(over) > 0
    assert bob.get(f"/documents/{doc}/view").status_code == 429
    assert len(entries("access_denied")) == 4
    assert len(entries("rate_limited")) == 1 and "kind=refused" in entries("rate_limited")[0].detail
    assert alice.get(f"/documents/{doc}").status_code == 200  # the owner is not affected
    clock.advance(11 * 60)
    assert bob.get(f"/documents/{doc}/download").status_code == 404  # free again, and recorded again
    assert len(entries("access_denied")) == 5


# ------------------------------------------------ probes

def test_probes_are_recorded_up_to_the_cap_then_summarised_once(make_client, clock, monkeypatch):
    monkeypatch.setattr(throttle, "PROBE_LOG_CAP", 5)
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")
    signup(bob, email="bob@example.com")
    for i in range(9):
        assert alice.get(f"/documents/{'0' * 31}{i}").status_code == 404  # always the plain 404
    assert len(entries("probe")) == 5
    summary = entries("rate_limited")
    assert len(summary) == 1 and "kind=probe" in summary[0].detail
    assert bob.get("/documents/not-a-uuid").status_code == 404  # another user has their own allowance
    assert [e.actor_email for e in entries("probe")].count("bob@example.com") == 1
    clock.advance(3601)
    alice.get("/documents/not-a-uuid")
    assert len(entries("probe")) == 7  # recording resumes


def test_probe_entries_hide_nothing_about_the_request_but_are_cleaned(make_client):
    c = make_client()
    signup(c, email="alice@example.com")
    c.get("/documents/" + "x" * 200)
    detail = entries("probe")[0].detail
    assert detail.startswith("attempt=open id=x") and len(detail) < 100


# ------------------------------------------------ signup

def test_signup_is_limited_site_wide_and_noted_once(make_client, clock, monkeypatch):
    monkeypatch.setattr(throttle, "SIGNUP_LIMIT", 3)
    for i in range(3):
        assert signup(make_client(), email=f"user{i}@example.com").status_code == 303
    c = make_client()
    token = csrf_from(c, "/signup")
    r1 = c.post("/signup", data={"csrf_token": token, "email": "late@example.com", "password": PASSWORD, "confirm_password": PASSWORD})
    r2 = c.post("/signup", data={"csrf_token": token, "email": "late2@example.com", "password": PASSWORD, "confirm_password": PASSWORD})
    assert r1.status_code == r2.status_code == 429 and retry_after(r1) > 0
    notes = entries("rate_limited")
    assert len(notes) == 1 and notes[0].actor_id is None and "kind=signup" in notes[0].detail
    clock.advance(11 * 60)
    assert signup(make_client(), email="late@example.com").status_code == 303


def test_duplicate_signups_do_not_run_the_slow_password_hash(make_client, monkeypatch):
    signup(make_client(), email="alice@example.com")
    import app.routes.auth as auth_routes

    def must_not_run(_):
        raise AssertionError("password hashing ran for a duplicate email")

    monkeypatch.setattr(auth_routes, "hash_password", must_not_run)
    c = make_client()
    r = c.post("/signup", data={"csrf_token": csrf_from(c, "/signup"), "email": "alice@example.com", "password": PASSWORD, "confirm_password": PASSWORD})
    assert r.status_code == 400 and "already exists" in r.text


# ------------------------------------------------ who sees the notes

def test_rate_limited_and_probe_entries_appear_on_the_admin_page(make_client, monkeypatch):
    from sqlalchemy import update
    from app.models import User

    monkeypatch.setattr(throttle, "PROBE_LOG_CAP", 1)
    admin, alice = make_client(), make_client()
    signup(admin, email="admin@example.com")
    signup(alice, email="alice@example.com")
    with SessionLocal() as db:
        db.execute(update(User).where(User.email == "admin@example.com").values(is_admin=True))
        db.commit()
    alice.get("/documents/not-a-uuid")
    alice.get("/documents/also-not-a-uuid")
    page = admin.get("/admin/audit").text
    assert "probe" in page and "rate_limited" in page