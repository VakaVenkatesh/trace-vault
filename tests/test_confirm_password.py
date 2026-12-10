from sqlalchemy import select

from app.db import SessionLocal
from app.models import AuditEntry, User
from tests.conftest import csrf_from

PASSWORD = "correct horse 9"


def post_signup(client, **fields):
    data = {"csrf_token": csrf_from(client, "/signup"), "email": "alice@example.com", **fields}
    return client.post("/signup", data=data)


def users():
    with SessionLocal() as db:
        return list(db.execute(select(User)).scalars())


def test_the_signup_form_asks_for_the_password_twice(client):
    page = client.get("/signup").text
    assert 'name="password"' in page and 'name="confirm_password"' in page
    assert "Confirm password" in page


def test_matching_passwords_create_the_account(client):
    r = post_signup(client, password=PASSWORD, confirm_password=PASSWORD)
    assert r.status_code == 303 and len(users()) == 1


def test_mismatched_passwords_are_refused_and_nothing_is_created(client):
    r = post_signup(client, password=PASSWORD, confirm_password="correct horse 8")
    assert r.status_code == 400 and "do not match" in r.text
    assert users() == []
    with SessionLocal() as db:
        assert db.execute(select(AuditEntry)).first() is None  # no signup happened, so no entry


def test_a_missing_or_empty_confirmation_is_refused(client):
    assert post_signup(client, password=PASSWORD).status_code == 400
    assert post_signup(client, password=PASSWORD, confirm_password="").status_code == 400
    assert users() == []


def test_the_page_keeps_the_email_but_never_echoes_a_password(client):
    r = post_signup(client, password=PASSWORD, confirm_password="something else 1")
    assert 'value="alice@example.com"' in r.text
    assert PASSWORD not in r.text and "something else 1" not in r.text


def test_a_weak_password_is_still_reported_as_weak(client):
    r = post_signup(client, password="short1", confirm_password="short1")
    assert r.status_code == 400 and "at least 8 characters" in r.text


def test_a_mismatch_is_caught_before_the_slow_password_hash(client, monkeypatch):
    import app.routes.auth as auth_routes

    def must_not_run(_):
        raise AssertionError("password hashing ran for a mismatched confirmation")

    monkeypatch.setattr(auth_routes, "hash_password", must_not_run)
    assert post_signup(client, password=PASSWORD, confirm_password="different 123").status_code == 400
