"""After deletion: the document is unreachable for everyone, but its audit history stays readable to owner and admin only."""
import pytest
from sqlalchemy import select, update

from app.db import SessionLocal
from app.models import AuditEntry, Document, Grant, User
from tests.conftest import csrf_from, signup

SECRET = b"DELETED CONTENT"


@pytest.fixture
def gone(make_client):
    class G:
        pass

    g = G()
    g.alice, g.bob, g.mallory, g.admin = (make_client() for _ in range(4))
    for name, c in [("alice", g.alice), ("bob", g.bob), ("mallory", g.mallory), ("admin", g.admin)]:
        signup(c, email=f"{name}@example.com")
    with SessionLocal() as db:
        db.execute(update(User).where(User.email == "admin@example.com").values(is_admin=True))
        db.commit()
        g.ids = {u.email.split("@")[0]: str(u.id) for u in db.execute(select(User)).scalars()}
    g.alice.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(g.alice, "/documents")},
        files={"file": ("old.txt", SECRET, "text/plain")},
    )
    with SessionLocal() as db:
        g.doc = str(db.execute(select(Document.id)).scalar_one())
    token = csrf_from(g.alice, "/documents")
    g.alice.post(f"/documents/{g.doc}/share", data={"csrf_token": token, "email": "bob@example.com", "level": "download"})
    g.alice.post(f"/documents/{g.doc}/delete", data={"csrf_token": csrf_from(g.alice, "/documents")})
    return g


def test_every_document_route_is_404_for_everyone_after_deletion(gone):
    for client in (gone.alice, gone.bob, gone.mallory, gone.admin):
        for path in ("", "/view", "/download", "/delete"):
            r = client.get(f"/documents/{gone.doc}{path}")
            assert r.status_code == 404, path
            assert SECRET not in r.content


def test_share_revoke_and_delete_do_nothing_after_deletion(gone):
    for client in (gone.alice, gone.admin, gone.mallory):
        token = csrf_from(client, "/documents")
        assert client.post(
            f"/documents/{gone.doc}/share", data={"csrf_token": token, "email": "mallory@example.com", "level": "download"}
        ).status_code == 404
        assert client.post(
            f"/documents/{gone.doc}/revoke", data={"csrf_token": token, "user_id": gone.ids["bob"]}
        ).status_code == 404
        assert client.post(f"/documents/{gone.doc}/delete", data={"csrf_token": token}).status_code == 404
    with SessionLocal() as db:
        assert db.execute(select(Grant)).first() is None
        assert db.execute(select(AuditEntry).where(AuditEntry.action == "delete")).scalars().all().__len__() == 1


def test_only_owner_and_admin_can_read_the_trail_of_a_deleted_document(gone):
    for client in (gone.alice, gone.admin):
        page = client.get(f"/documents/{gone.doc}/audit")
        assert page.status_code == 200 and "delete" in page.text and "upload" in page.text
    for client in (gone.bob, gone.mallory):  # bob once had download access
        r = client.get(f"/documents/{gone.doc}/audit")
        assert r.status_code == 404
        assert "upload" not in r.text and "delete" not in r.text