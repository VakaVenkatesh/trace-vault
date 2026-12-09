"""G5: every action writes exactly one entry, nothing can be edited or removed, tampering is detectable."""
import threading
import uuid

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app import audit
from app.db import SessionLocal, engine
from app.models import AuditEntry, Document, User
from tests.conftest import csrf_from, login, signup


def entries():
    with SessionLocal() as db:
        return list(db.execute(select(AuditEntry).order_by(AuditEntry.id)).scalars())


def actions():
    return [e.action for e in entries()]


def post(client, path, **data):
    return client.post(path, data={"csrf_token": csrf_from(client, "/documents"), **data})


def upload(client, content=b"hello", name="a.txt"):
    r = client.post(
        "/documents/upload", data={"csrf_token": csrf_from(client, "/documents")}, files={"file": (name, content, "text/plain")}
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        return str(db.execute(select(Document.id).where(Document.filename == name)).scalar_one())


def user_id(email):
    with SessionLocal() as db:
        return db.execute(select(User.id).where(User.email == email)).scalar_one()


@pytest.fixture
def two(make_client):
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")
    signup(bob, email="bob@example.com")
    return alice, bob


# ---------------------------------------------------- one entry per action

def test_every_action_writes_exactly_one_entry_in_order(make_client):
    alice, bob = make_client(), make_client()
    signup(alice, email="alice@example.com")  # 1 signup
    signup(bob, email="bob@example.com")  # 2 signup
    doc = upload(alice)  # 3 upload
    post(alice, f"/documents/{doc}/share", email="bob@example.com", level="download")  # 4 share
    bob.get(f"/documents/{doc}/view")  # 5 view
    bob.get(f"/documents/{doc}/download")  # 6 download
    post(alice, f"/documents/{doc}/revoke", user_id=str(user_id("bob@example.com")))  # 7 revoke
    post(alice, f"/documents/{doc}/delete")  # 8 delete
    post(alice, "/logout")  # 9 logout
    login(alice, email="alice@example.com", password="correct horse 9")  # 10 login
    alice.cookies.clear()
    login(alice, email="alice@example.com", password="wrong password 1")  # 11 login_failed
    assert actions() == [
        "signup", "signup", "upload", "share", "view", "download", "revoke", "delete", "logout", "login", "login_failed",
    ]


def test_entry_records_who_what_which_document_and_when(two):
    alice, bob = two
    doc = upload(alice)
    post(alice, f"/documents/{doc}/share", email="bob@example.com", level="view")
    share = [e for e in entries() if e.action == "share"][0]
    assert share.actor_id == user_id("alice@example.com") and share.actor_email == "alice@example.com"
    assert str(share.document_id) == doc
    assert share.target_user_id == user_id("bob@example.com")
    assert "outcome=granted" in share.detail and "level=view" in share.detail
    assert share.created_at is not None


def test_share_outcome_is_logged_truthfully_even_though_the_screen_is_neutral(two):
    alice, _ = two
    doc = upload(alice)
    post(alice, f"/documents/{doc}/share", email="nobody@example.com", level="view")
    post(alice, f"/documents/{doc}/share", email="alice@example.com", level="view")
    shares = [e for e in entries() if e.action == "share"]
    assert "outcome=no_such_user" in shares[0].detail and shares[0].target_user_id is None
    assert "outcome=owner_already_has_access" in shares[1].detail


def test_revoke_with_nothing_to_remove_is_still_one_entry(two):
    alice, bob = two
    doc = upload(alice)
    post(alice, f"/documents/{doc}/revoke", user_id=str(user_id("bob@example.com")))
    revoke = [e for e in entries() if e.action == "revoke"]
    assert len(revoke) == 1 and "outcome=no_grant" in revoke[0].detail


def test_failed_logins_are_recorded_for_known_and_unknown_emails(make_client):
    c = make_client()
    signup(c, email="alice@example.com")
    c.cookies.clear()
    login(c, email="alice@example.com", password="wrong password 1")
    login(c, email="ghost@example.com", password="whatever 123")
    failed = [e for e in entries() if e.action == "login_failed"]
    assert failed[0].actor_id == user_id("alice@example.com") and "bad_password" in failed[0].detail
    assert failed[1].actor_id is None and failed[1].actor_email == "ghost@example.com"


def test_actions_that_do_not_happen_write_nothing(make_client, two):
    alice, _ = two
    before = len(entries())
    signup(make_client(), email="alice@example.com")  # duplicate signup, refused
    assert alice.post("/documents/upload", data={"csrf_token": "forged"}, files={"file": ("x", b"y", "text/plain")}).status_code == 403
    doc = upload(alice)
    count = len(entries())
    post(alice, f"/documents/{doc}/share", email="bob@example.com", level="superuser")  # invalid level
    alice.post("/documents/upload", data={"csrf_token": csrf_from(alice, "/documents")}, files={"file": ("e", b"", "text/plain")})
    assert len(entries()) == count == before + 1  # only the one real upload


def test_logout_without_a_session_writes_nothing(make_client):
    c = make_client()
    token = csrf_from(c, "/login")
    assert c.post("/logout", data={"csrf_token": token}).status_code == 303
    assert entries() == []


# ---------------------------------------------------- denied attempts

def test_denied_attempts_are_recorded_with_reason(make_client, two):
    alice, bob = two
    mallory = make_client()
    signup(mallory, email="mallory@example.com")
    doc = upload(alice)
    assert mallory.get(f"/documents/{doc}/download").status_code == 404
    post(alice, f"/documents/{doc}/share", email="bob@example.com", level="view")
    assert bob.get(f"/documents/{doc}/download").status_code == 403
    assert post(bob, f"/documents/{doc}/share", email="mallory@example.com", level="download").status_code == 403
    denied = [e for e in entries() if e.action == "access_denied"]
    assert [(e.actor_email, e.detail) for e in denied] == [
        ("mallory@example.com", "attempt=download reason=not_shared"),
        ("bob@example.com", "attempt=download reason=view_only"),
        ("bob@example.com", "attempt=share reason=not_owner"),
    ]
    assert all(str(e.document_id) == doc for e in denied)


def test_admin_without_a_grant_is_recorded_when_refused_contents(make_client, two):
    alice, _ = two
    admin = make_client()
    signup(admin, email="admin@example.com")
    with SessionLocal() as db:
        db.execute(update(User).where(User.email == "admin@example.com").values(is_admin=True))
        db.commit()
    doc = upload(alice)
    assert admin.get(f"/documents/{doc}/download").status_code == 403
    assert entries()[-1].detail == "attempt=download reason=admin_no_grant"


def test_logged_out_visitors_leave_no_entries(make_client, two):
    anon = make_client()
    before = len(entries())
    anon.get(f"/documents/{uuid.uuid4()}/download")
    anon.get("/documents/not-a-uuid/view")
    assert len(entries()) == before


def test_unknown_and_malformed_ids_are_recorded_as_probes(two):
    alice, _ = two
    missing = str(uuid.uuid4())
    assert alice.get(f"/documents/{missing}/download").status_code == 404
    assert alice.get("/documents/not-a-uuid/view").status_code == 404
    probes = [e for e in entries() if e.action == "probe"]
    assert [(e.actor_email, e.detail) for e in probes] == [
        ("alice@example.com", f"attempt=download id={missing}"),
        ("alice@example.com", "attempt=view id=not-a-uuid"),
    ]
    assert all(e.document_id is None for e in probes)


# ---------------------------------------------------- atomic with the action

def test_if_the_audit_entry_cannot_be_written_the_action_does_not_happen(two, monkeypatch):
    alice, _ = two

    def broken(*args, **kwargs):
        raise RuntimeError("audit store unavailable")

    monkeypatch.setattr(audit, "record", broken)
    with pytest.raises(RuntimeError):
        alice.post(
            "/documents/upload",
            data={"csrf_token": csrf_from(alice, "/documents")},
            files={"file": ("x.txt", b"data", "text/plain")},
        )
    with SessionLocal() as db:
        assert db.execute(select(Document)).first() is None  # no action without its entry


# ---------------------------------------------------- append-only, enforced by the database

def test_database_refuses_update_delete_and_truncate_on_the_audit_log(two):
    upload(two[0])
    before = entries()
    first_id = before[0].id
    for statement in (
        "UPDATE audit_log SET detail = 'edited'",
        f"UPDATE audit_log SET actor_email = 'someone@else.com' WHERE id = {first_id}",
        f"DELETE FROM audit_log WHERE id = {first_id}",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            with engine.begin() as conn:  # the application's own database connection
                conn.execute(text(statement))
    assert [e.entry_hash for e in entries()] == [e.entry_hash for e in before]


def test_the_app_has_no_route_that_changes_the_audit_log(two):
    alice, _ = two
    doc = upload(alice)
    for method in ("put", "patch", "delete"):
        assert getattr(alice, method)(f"/documents/{doc}/audit").status_code in (404, 405)
        assert getattr(alice, method)("/admin/audit").status_code in (404, 405)
    assert alice.post(f"/documents/{doc}/audit", data={}).status_code in (404, 405, 403)


# ---------------------------------------------------- tamper evidence

def tamper(sql, **params):
    """Simulates someone with direct database access who switches the trigger off first."""
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        conn.execute(text(sql), params)
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))


def make_history(two):
    alice, bob = two
    doc = upload(alice)
    post(alice, f"/documents/{doc}/share", email="bob@example.com", level="download")
    bob.get(f"/documents/{doc}/download")
    return doc


def test_chain_verifies_on_untouched_history(two):
    make_history(two)
    with SessionLocal() as db:
        result = audit.verify_chain(db)
    assert result.ok and result.checked == len(entries())


def test_empty_log_verifies(two):
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    # two fixtures already wrote signups; clear them the way a fresh database would be
    tamper("TRUNCATE audit_log")
    with SessionLocal() as db:
        assert audit.verify_chain(db) == audit.Verification(True, 0)


def test_editing_an_entry_is_detected(two):
    make_history(two)
    target = entries()[2]
    tamper("UPDATE audit_log SET detail = 'nothing to see' WHERE id = :id", id=target.id)
    with SessionLocal() as db:
        result = audit.verify_chain(db)
    assert not result.ok and result.bad_entry_id == target.id


def test_changing_the_actor_is_detected(two):
    make_history(two)
    target = entries()[3]
    tamper("UPDATE audit_log SET actor_email = 'bob@example.com' WHERE id = :id", id=target.id)
    with SessionLocal() as db:
        assert not audit.verify_chain(db).ok


def test_removing_a_middle_entry_is_detected(two):
    make_history(two)
    victim = entries()[2]
    tamper("DELETE FROM audit_log WHERE id = :id", id=victim.id)
    with SessionLocal() as db:
        result = audit.verify_chain(db)
    assert not result.ok and result.bad_entry_id == entries()[2].id


def test_command_line_check_reports_ok_and_broken(two, capsys):
    from app import verify_audit

    make_history(two)
    assert verify_audit.main() == 0
    assert "OK:" in capsys.readouterr().out
    tamper("UPDATE audit_log SET detail = 'x' WHERE id = :id", id=entries()[1].id)
    assert verify_audit.main() == 1
    assert "BROKEN:" in capsys.readouterr().out


def test_simultaneous_writers_cannot_fork_the_chain(two):
    def writer():
        for _ in range(15):
            with SessionLocal() as db:
                audit.record(db, "login_failed", actor_email="race@example.com", detail="load test")
                db.commit()

    threads = [threading.Thread(target=writer) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with SessionLocal() as db:
        result = audit.verify_chain(db)
    assert result.ok and result.checked == len(entries()) and len(entries()) >= 60


# ---------------------------------------------------- who can read the trail

def test_owner_sees_the_trail_for_their_own_document_only(two):
    alice, bob = two
    doc = make_history(two)
    other = upload(bob, name="bobs.txt")
    page = alice.get(f"/documents/{doc}/audit")
    assert page.status_code == 200
    assert "share" in page.text and "download" in page.text and "bob@example.com" in page.text
    assert "bobs.txt" not in page.text and other not in page.text


def test_others_cannot_read_a_documents_trail(make_client, two):
    alice, bob = two
    doc = make_history(two)
    mallory = make_client()
    signup(mallory, email="mallory@example.com")
    for client in (bob, mallory):  # bob has download access, still no right to the trail
        r = client.get(f"/documents/{doc}/audit")
        assert r.status_code == 404
        assert "share" not in r.text
    assert entries()[-1].detail == "attempt=audit reason=not_owner"


def test_admin_sees_every_trail_and_the_chain_status(make_client, two):
    alice, _ = two
    doc = make_history(two)
    admin = make_client()
    signup(admin, email="admin@example.com")
    with SessionLocal() as db:
        db.execute(update(User).where(User.email == "admin@example.com").values(is_admin=True))
        db.commit()
    assert admin.get(f"/documents/{doc}/audit").status_code == 200
    page = admin.get("/admin/audit")
    assert page.status_code == 200 and "Chain verified" in page.text and "a.txt" in page.text
    tamper("UPDATE audit_log SET detail = 'x' WHERE id = :id", id=entries()[0].id)
    assert "Chain broken" in admin.get("/admin/audit").text


def test_admin_audit_page_is_admin_only(two):
    alice, bob = two
    for c in (alice, bob):
        assert c.get("/admin/audit").status_code == 404


def test_trail_of_a_deleted_document_stays_readable_to_its_owner(two):
    alice, _ = two
    doc = upload(alice)
    post(alice, f"/documents/{doc}/delete")
    page = alice.get(f"/documents/{doc}/audit")
    assert page.status_code == 200 and "delete" in page.text and "upload" in page.text


def test_pagination_shows_50_per_page_and_survives_bad_page_numbers(two):
    alice, _ = two
    doc = upload(alice)
    with SessionLocal() as db:
        for i in range(120):
            audit.record(db, "view", actor=db.get(User, user_id("alice@example.com")), document_id=uuid.UUID(doc), detail=f"n={i}")
        db.commit()
    first = alice.get(f"/documents/{doc}/audit").text
    assert first.count("<tr>") - 1 == 50 and "Older" in first and "Newer" not in first
    last = alice.get(f"/documents/{doc}/audit?page=3").text
    assert "Newer" in last and "Older" not in last
    for bad in ("abc", "-5", "0", "99999"):
        assert alice.get(f"/documents/{doc}/audit?page={bad}").status_code == 200


def test_entry_text_is_escaped_in_the_audit_page(two):
    alice, _ = two
    doc = upload(alice, name="<img src=x onerror=alert(1)>.txt")
    page = alice.get(f"/documents/{doc}/audit").text
    assert "<img src=x" not in page and "&lt;img src=x" in page