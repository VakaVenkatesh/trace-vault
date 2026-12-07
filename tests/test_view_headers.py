import pytest
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Document
from tests.conftest import csrf_from, signup


@pytest.fixture
def shared_view_only(make_client):
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")
    signup(bob, email="bob@example.com")
    alice.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(alice, "/documents")},
        files={"file": ("notes.txt", b"plain notes", "text/plain")},
    )
    with SessionLocal() as db:
        doc = str(db.execute(select(Document.id)).scalar_one())
    alice.post(
        f"/documents/{doc}/share",
        data={"csrf_token": csrf_from(alice, "/documents"), "email": "bob@example.com", "level": "view"},
    )
    return bob, doc


def test_view_is_served_inline_and_never_cached(shared_view_only):
    bob, doc = shared_view_only
    r = bob.get(f"/documents/{doc}/view")
    assert r.status_code == 200 and r.content == b"plain notes"
    assert r.headers["content-disposition"].startswith("inline")
    assert "no-store" in r.headers["cache-control"]
    assert r.headers["content-type"].startswith("text/plain")


def test_view_only_user_is_refused_the_download_that_view_does_not_replace(shared_view_only):
    bob, doc = shared_view_only
    r = bob.get(f"/documents/{doc}/download")
    assert r.status_code == 403 and b"plain notes" not in r.content
