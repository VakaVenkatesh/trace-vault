"""The hard-gate tests: G1 (no unauthorised access), G2 (revoke is immediate),
G3 (permission levels), G4 (owners only)."""
import uuid

import pytest
from sqlalchemy import select, update

from app.db import SessionLocal
from app.files import sniff_inline_type
from app.models import Document, DocumentBlob, Grant, User
from tests.conftest import csrf_from, signup

SECRET = b"TOP SECRET QUARTERLY NUMBERS"


@pytest.fixture
def world(make_client):
    """alice owns a text document; bob, carol, mallory and an admin exist and are logged in."""

    class World:
        pass

    w = World()
    w.alice, w.bob, w.carol, w.mallory, w.admin = (make_client() for _ in range(5))
    for name, c in [("alice", w.alice), ("bob", w.bob), ("carol", w.carol), ("mallory", w.mallory), ("admin", w.admin)]:
        assert signup(c, email=f"{name}@example.com").status_code == 303
    with SessionLocal() as db:
        db.execute(update(User).where(User.email == "admin@example.com").values(is_admin=True))
        db.commit()
    token = csrf_from(w.alice, "/documents")
    r = w.alice.post(
        "/documents/upload", data={"csrf_token": token}, files={"file": ("report.txt", SECRET, "text/plain")}
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        w.doc_id = str(db.execute(select(Document.id)).scalar_one())
        w.ids = {u.email.split("@")[0]: str(u.id) for u in db.execute(select(User)).scalars()}
    return w


def post(client, path, **data):
    return client.post(path, data={"csrf_token": csrf_from(client, "/documents"), **data})


def share(world, who, level="view", client=None):
    return post(client or world.alice, f"/documents/{world.doc_id}/share", email=f"{who}@example.com", level=level)


def grants():
    with SessionLocal() as db:
        return db.execute(select(Grant)).scalars().all()


# ---------------------------------------------------------------- G1

def test_stranger_gets_404_on_every_document_route(world):
    d = world.doc_id
    for path in (f"/documents/{d}", f"/documents/{d}/view", f"/documents/{d}/download", f"/documents/{d}/delete"):
        r = world.mallory.get(path)
        assert r.status_code == 404, path
        assert SECRET not in r.content


def test_stranger_response_is_identical_to_nonexistent_id(world):
    real = world.mallory.get(f"/documents/{world.doc_id}/download")
    fake = world.mallory.get(f"/documents/{uuid.uuid4()}/download")
    assert real.status_code == fake.status_code == 404
    assert real.text == fake.text


def test_malformed_ids_are_404(world):
    for bad in ("1", "abc", "../../etc/passwd", "00000000-0000-0000-0000-00000000000g"):
        assert world.alice.get(f"/documents/{bad}").status_code == 404


def test_logged_out_visitor_is_sent_to_login_and_gets_no_bytes(make_client, world):
    anon = make_client()
    for path in (f"/documents/{world.doc_id}", f"/documents/{world.doc_id}/view", f"/documents/{world.doc_id}/download"):
        r = anon.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        assert SECRET not in r.content


def test_stranger_cannot_share_revoke_or_delete(world):
    d = world.doc_id
    assert share(world, "mallory", "download", client=world.mallory).status_code == 404
    assert post(world.mallory, f"/documents/{d}/revoke", user_id=world.ids["bob"]).status_code == 404
    assert post(world.mallory, f"/documents/{d}/delete").status_code == 404
    assert grants() == []
    with SessionLocal() as db:
        assert db.execute(select(Document.deleted_at)).scalar_one() is None


def test_private_by_default_nobody_else_can_open_it(world):
    for c in (world.bob, world.carol, world.mallory):
        assert c.get(f"/documents/{world.doc_id}/view").status_code == 404
        assert c.get(f"/documents/{world.doc_id}/download").status_code == 404


def test_shared_with_bob_does_not_leak_to_carol(world):
    share(world, "bob", "download")
    assert world.bob.get(f"/documents/{world.doc_id}/download").status_code == 200
    assert world.carol.get(f"/documents/{world.doc_id}/download").status_code == 404


# ---------------------------------------------------------------- G3

def test_view_grant_can_view_but_not_download(world):
    share(world, "bob", "view")
    v = world.bob.get(f"/documents/{world.doc_id}/view")
    assert v.status_code == 200 and v.content == SECRET
    d = world.bob.get(f"/documents/{world.doc_id}/download")
    assert d.status_code == 403
    assert "only have view access" in d.text
    assert SECRET not in d.content


def test_download_grant_can_download_with_attachment_headers(world):
    share(world, "bob", "download")
    d = world.bob.get(f"/documents/{world.doc_id}/download")
    assert d.status_code == 200 and d.content == SECRET
    assert d.headers["content-disposition"].startswith("attachment")
    assert d.headers["content-type"] == "application/octet-stream"
    assert "no-store" in d.headers["cache-control"]


def test_sharing_again_updates_the_level_both_ways(world):
    share(world, "bob", "view")
    assert world.bob.get(f"/documents/{world.doc_id}/download").status_code == 403
    share(world, "bob", "download")
    assert world.bob.get(f"/documents/{world.doc_id}/download").status_code == 200
    share(world, "bob", "view")
    assert world.bob.get(f"/documents/{world.doc_id}/download").status_code == 403
    assert len(grants()) == 1  # still one row


def test_invalid_level_is_rejected(world):
    assert share(world, "bob", "owner").status_code == 400
    assert grants() == []


def test_shared_documents_appear_in_shared_with_me(world):
    share(world, "bob", "view")
    page = world.bob.get("/documents").text
    assert "report.txt" in page and "alice@example.com" in page
    assert "report.txt" not in world.carol.get("/documents").text


# ---------------------------------------------------------------- G2

def test_revoke_takes_effect_on_the_very_next_request(world):
    share(world, "bob", "download")
    # Bob loads everything once, so he holds a working session, working URLs and working ids.
    assert world.bob.get(f"/documents/{world.doc_id}/download").status_code == 200
    assert world.bob.get(f"/documents/{world.doc_id}/view").status_code == 200
    assert world.bob.get(f"/documents/{world.doc_id}").status_code == 200

    r = post(world.alice, f"/documents/{world.doc_id}/revoke", user_id=world.ids["bob"])
    assert r.status_code == 303

    for path in (f"/documents/{world.doc_id}/download", f"/documents/{world.doc_id}/view", f"/documents/{world.doc_id}"):
        r = world.bob.get(path)
        assert r.status_code == 404, path
        assert SECRET not in r.content
    assert "report.txt" not in world.bob.get("/documents").text


def test_revoke_only_affects_the_named_user(world):
    share(world, "bob", "download")
    share(world, "carol", "view")
    post(world.alice, f"/documents/{world.doc_id}/revoke", user_id=world.ids["bob"])
    assert world.bob.get(f"/documents/{world.doc_id}/view").status_code == 404
    assert world.carol.get(f"/documents/{world.doc_id}/view").status_code == 200


def test_revoke_is_safe_to_repeat_and_user_can_be_shared_again(world):
    share(world, "bob", "view")
    for _ in range(2):
        assert post(world.alice, f"/documents/{world.doc_id}/revoke", user_id=world.ids["bob"]).status_code == 303
    assert world.bob.get(f"/documents/{world.doc_id}/view").status_code == 404
    share(world, "bob", "view")
    assert world.bob.get(f"/documents/{world.doc_id}/view").status_code == 200


# ---------------------------------------------------------------- G4

def test_grantee_cannot_share_revoke_or_delete_even_with_download(world):
    share(world, "bob", "download")
    d = world.doc_id
    assert share(world, "carol", "download", client=world.bob).status_code == 403
    assert post(world.bob, f"/documents/{d}/revoke", user_id=world.ids["bob"]).status_code == 403
    assert post(world.bob, f"/documents/{d}/delete").status_code == 403
    assert world.bob.get(f"/documents/{d}/delete").status_code == 403
    assert [g.level for g in grants()] == ["download"]  # unchanged
    with SessionLocal() as db:
        assert db.execute(select(Document.deleted_at)).scalar_one() is None


def test_grantee_does_not_see_who_else_has_access(world):
    share(world, "bob", "view")
    share(world, "carol", "view")
    page = world.bob.get(f"/documents/{world.doc_id}").text
    assert "carol@example.com" not in page and "Revoke" not in page and "Share" not in page.replace("Shared", "")


def test_admin_can_manage_sharing_but_not_open_contents(world):
    d = world.doc_id
    assert world.admin.get(f"/documents/{d}").status_code == 200  # management page
    assert world.admin.get(f"/documents/{d}/view").status_code == 403
    assert world.admin.get(f"/documents/{d}/download").status_code == 403
    assert SECRET not in world.admin.get(f"/documents/{d}/download").content
    assert share(world, "bob", "view", client=world.admin).status_code == 303
    assert len(grants()) == 1
    assert post(world.admin, f"/documents/{d}/revoke", user_id=world.ids["bob"]).status_code == 303
    assert grants() == []


def test_admin_can_open_contents_once_it_is_shared_like_anyone_else(world):
    share(world, "admin", "view")
    assert world.admin.get(f"/documents/{world.doc_id}/view").content == SECRET


def test_admin_listing_is_admin_only(world):
    assert "report.txt" in world.admin.get("/admin/documents").text
    for c in (world.alice, world.bob, world.mallory):
        assert c.get("/admin/documents").status_code == 404


def test_owner_delete_removes_bytes_and_access_but_keeps_a_tombstone(world):
    share(world, "bob", "download")
    confirm = world.alice.get(f"/documents/{world.doc_id}/delete")
    assert confirm.status_code == 200 and "Delete this document?" in confirm.text
    r = post(world.alice, f"/documents/{world.doc_id}/delete")
    assert r.status_code == 303
    with SessionLocal() as db:
        doc = db.execute(select(Document)).scalar_one()
        assert doc.deleted_at is not None
        assert db.execute(select(DocumentBlob)).first() is None
        assert db.execute(select(Grant)).first() is None
    for c in (world.alice, world.bob):
        assert c.get(f"/documents/{world.doc_id}/download").status_code == 404
    assert "report.txt" not in world.alice.get("/documents").text


def test_admin_can_delete_someone_elses_document(world):
    assert post(world.admin, f"/documents/{world.doc_id}/delete").status_code == 303
    assert world.alice.get(f"/documents/{world.doc_id}").status_code == 404


def test_state_changing_routes_need_csrf(world):
    d = world.doc_id
    for path, data in [
        (f"/documents/{d}/share", {"email": "bob@example.com", "level": "view"}),
        (f"/documents/{d}/revoke", {"user_id": world.ids["bob"]}),
        (f"/documents/{d}/delete", {}),
    ]:
        assert world.alice.post(path, data={**data, "csrf_token": "forged"}).status_code == 403
    assert grants() == []


# ------------------------------------------------- sharing with unknown users

def test_unknown_email_gets_the_same_answer_as_a_real_one(world):
    real = share(world, "bob", "view")
    unknown = post(world.alice, f"/documents/{world.doc_id}/share", email="nobody@example.com", level="view")
    assert real.status_code == unknown.status_code == 303
    assert real.headers["location"] == unknown.headers["location"]
    assert len(grants()) == 1  # only the real user got access
    with SessionLocal() as db:
        assert db.execute(select(User).where(User.email == "nobody@example.com")).first() is None


def test_sharing_with_yourself_creates_no_grant(world):
    assert share(world, "alice", "download").status_code == 303
    assert grants() == []


def test_share_email_is_case_insensitive(world):
    r = post(world.alice, f"/documents/{world.doc_id}/share", email="  BOB@Example.com ", level="view")
    assert r.status_code == 303 and len(grants()) == 1


# ------------------------------------------------- how files are shown

def upload_as(client, name, content, declared):
    return client.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(client, "/documents")},
        files={"file": (name, content, declared)},
    )


def doc_id_of(name):
    with SessionLocal() as db:
        return str(db.execute(select(Document.id).where(Document.filename == name)).scalar_one())


def test_html_upload_is_shown_as_plain_text_never_as_html(world):
    page = b"<html><script>alert(document.cookie)</script></html>"
    upload_as(world.alice, "evil.html", page, "text/html")  # the uploader claims it is HTML
    r = world.alice.get(f"/documents/{doc_id_of('evil.html')}/view")
    assert r.headers["content-type"].startswith("text/plain")
    assert r.headers["x-content-type-options"] == "nosniff"


def test_unknown_binary_has_no_inline_preview_and_view_only_user_gets_no_bytes(world):
    blob = b"\x00\x01\x02 binary \xff\xfe"
    upload_as(world.alice, "data.bin", blob, "application/octet-stream")
    did = doc_id_of("data.bin")
    post(world.alice, f"/documents/{did}/share", email="bob@example.com", level="view")
    r = world.bob.get(f"/documents/{did}/view")
    assert r.status_code == 200 and "Preview not available" in r.text
    assert blob not in r.content
    assert world.bob.get(f"/documents/{did}/download").status_code == 403


def test_declared_type_is_ignored_when_bytes_disagree(world):
    upload_as(world.alice, "fake.pdf", b"\x00\x01\x02not a pdf", "application/pdf")
    r = world.alice.get(f"/documents/{doc_id_of('fake.pdf')}/view")
    assert "Preview not available" in r.text  # not served as application/pdf


def test_sniffing_recognises_real_formats():
    assert sniff_inline_type(b"%PDF-1.7 ...") == "application/pdf"
    assert sniff_inline_type(b"\x89PNG\r\n\x1a\nxxxx") == "image/png"
    assert sniff_inline_type(b"\xff\xd8\xff\xe0xxxx") == "image/jpeg"
    assert sniff_inline_type("héllo wörld".encode()) == "text/plain; charset=utf-8"
    assert sniff_inline_type(b"a\x00b") is None
    assert sniff_inline_type(b"abc\xff\xfe") is None


def test_filename_in_download_header_cannot_inject_headers(world):
    upload_as(world.alice, 'r\u00e9port "final"\r\nX-Evil: 1.txt', b"hello", "text/plain")
    with SessionLocal() as db:
        did = str(db.execute(select(Document.id).order_by(Document.created_at.desc())).scalars().first())
    r = world.alice.get(f"/documents/{did}/download")
    assert r.status_code == 200
    assert "\n" not in r.headers["content-disposition"] and "\r" not in r.headers["content-disposition"]
    assert "x-evil" not in {k.lower() for k in r.headers}
