"""The keyed (HMAC) audit chain, and the older plain-SHA-256 entries it has to keep accepting."""
from dataclasses import replace

import pytest
from sqlalchemy import select, text

from app import audit
from app.config import Settings, settings
from app.db import SessionLocal, engine
from app.models import AuditEntry, utcnow


def add_entry(db, version, action="login_failed", detail=""):
    """Append an entry the way record() does, but with a chosen hash version."""
    prev = db.execute(select(AuditEntry.entry_hash).order_by(AuditEntry.id.desc()).limit(1)).scalar_one_or_none()
    prev = prev or audit.GENESIS_HASH
    entry_id = db.execute(text("SELECT nextval(pg_get_serial_sequence('audit_log', 'id'))")).scalar_one()
    entry = AuditEntry(
        id=entry_id, created_at=utcnow(), actor_id=None, actor_email="someone@example.com", action=action,
        document_id=None, target_user_id=None, detail=detail, prev_hash=prev, entry_hash="", hash_version=version,
    )
    entry.entry_hash = audit.compute_hash(
        entry.id, entry.created_at, entry.actor_id, entry.actor_email, entry.action,
        entry.document_id, entry.target_user_id, entry.detail, entry.prev_hash, version,
    )
    db.add(entry)
    db.flush()
    return entry


def tamper(sql, **params):
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        conn.execute(text(sql), params)
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))


def verify():
    with SessionLocal() as db:
        return audit.verify_chain(db)


def test_new_entries_are_keyed_and_not_plain_sha256():
    with SessionLocal() as db:
        entry = audit.record(db, "login_failed", actor_email="x@example.com", detail="d")
        db.commit()
        plain = audit.compute_hash(
            entry.id, entry.created_at, entry.actor_id, entry.actor_email, entry.action,
            entry.document_id, entry.target_user_id, entry.detail, entry.prev_hash, 1,
        )
        assert entry.hash_version == 2 and entry.entry_hash != plain


def test_old_unkeyed_entries_keep_verifying_with_keyed_ones_after_them():
    with SessionLocal() as db:
        add_entry(db, 1)
        add_entry(db, 1)
        audit.record(db, "login_failed", actor_email="x@example.com")
        audit.record(db, "login_failed", actor_email="x@example.com")
        db.commit()
    result = verify()
    assert result.ok and result.checked == 4 and result.keyed == 2


def test_an_attacker_without_the_key_cannot_edit_a_keyed_entry():
    with SessionLocal() as db:
        add_entry(db, 2, detail="original")
        add_entry(db, 2, detail="second")
        db.commit()
        target = db.execute(select(AuditEntry).order_by(AuditEntry.id)).scalars().first()
        edited = audit.compute_hash(  # the best they can do: a plain SHA-256 of the edited entry
            target.id, target.created_at, target.actor_id, target.actor_email, target.action,
            target.document_id, target.target_user_id, "edited", target.prev_hash, 1,
        )
        tid = target.id
    tamper("UPDATE audit_log SET detail = 'edited', entry_hash = :h WHERE id = :id", h=edited, id=tid)
    assert not verify().ok
    tamper("UPDATE audit_log SET hash_version = 1 WHERE id = :id", id=tid)  # and relabelling it as old does not help
    assert not verify().ok


def test_editing_an_old_unkeyed_entry_breaks_the_keyed_entries_that_follow():
    with SessionLocal() as db:
        first = add_entry(db, 1, detail="old")
        audit.record(db, "login_failed", actor_email="x@example.com")
        db.commit()
        edited = audit.compute_hash(  # recomputed correctly, which is possible for an unkeyed entry
            first.id, first.created_at, first.actor_id, first.actor_email, first.action,
            first.document_id, first.target_user_id, "rewritten", first.prev_hash, 1,
        )
        fid = first.id
    tamper("UPDATE audit_log SET detail = 'rewritten', entry_hash = :h WHERE id = :id", h=edited, id=fid)
    result = verify()
    assert not result.ok  # the keyed entry after it still points at the old hash and cannot be fixed without the key


def test_a_keyed_entry_cannot_be_followed_by_an_unkeyed_one():
    with SessionLocal() as db:
        add_entry(db, 2)
        add_entry(db, 1)  # a consistent chain, but it goes from keyed back to unkeyed
        db.commit()
    result = verify()
    assert not result.ok and "version" in result.reason


def test_the_wrong_key_is_detected(monkeypatch):
    with SessionLocal() as db:
        audit.record(db, "login_failed", actor_email="x@example.com")
        db.commit()
    monkeypatch.setattr(audit, "settings", replace(settings, audit_hmac_key="a-completely-different-key-with-32-chars"))
    assert not verify().ok


def test_the_command_line_check_reports_how_many_entries_are_keyed(capsys):
    from app import verify_audit

    with SessionLocal() as db:
        add_entry(db, 1)
        audit.record(db, "login_failed", actor_email="x@example.com")
        db.commit()
    assert verify_audit.main() == 0
    assert "2 audit entries verified (1 keyed)" in capsys.readouterr().out


@pytest.mark.parametrize("value", [None, "", "too-short"])
def test_the_app_refuses_to_start_without_a_proper_audit_key(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("AUDIT_HMAC_KEY")
    else:
        monkeypatch.setenv("AUDIT_HMAC_KEY", value)
    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
        Settings.from_env()


def test_the_new_actions_are_accepted_by_the_database():
    with SessionLocal() as db:
        audit.record(db, "probe", actor_email="x@example.com", detail="attempt=view id=x")
        audit.record(db, "rate_limited", actor_email="x@example.com", detail="kind=probe")
        db.commit()
    assert verify().ok
