"""The audit trail: writing entries and verifying the hash chain.

record() is called INSIDE the same database transaction as the action it
describes. If the action fails and rolls back, its audit entry rolls back too;
if the action commits, so does the entry. That is how every action gets exactly
one entry, with no gaps.
"""
import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AUDIT_ACTIONS, AuditEntry, User, utcnow

GENESIS_HASH = "0" * 64
_LOCK_KEY = 7314001  # arbitrary number identifying "the audit chain" for Postgres advisory locks
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value: str | None, limit: int) -> str:
    return _CONTROL.sub(" ", value or "")[:limit]


def actor_email_key(email: str) -> str:
    """The form in which a typed email is stored in the log (control characters replaced, length capped)."""
    return _clean(email, 254)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_hash(
    entry_id: int,
    created_at: datetime,
    actor_id: uuid.UUID | None,
    actor_email: str | None,
    action: str,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    detail: str,
    prev_hash: str,
) -> str:
    """SHA-256 over every field of the entry plus the previous entry's hash."""
    payload = json.dumps(
        [
            entry_id,
            _stamp(created_at),
            str(actor_id) if actor_id else "",
            actor_email or "",
            action,
            str(document_id) if document_id else "",
            str(target_user_id) if target_user_id else "",
            detail,
            prev_hash,
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def record(
    db: Session,
    action: str,
    *,
    actor: User | None = None,
    actor_email: str | None = None,
    document_id: uuid.UUID | None = None,
    target_user_id: uuid.UUID | None = None,
    detail: str = "",
) -> AuditEntry:
    """Append one entry to the chain. Does NOT commit: the caller's commit does."""
    if action not in AUDIT_ACTIONS:
        raise ValueError(f"unknown audit action: {action}")

    # One writer at a time, so two requests cannot both build on the same
    # previous hash and fork the chain. The lock is released automatically
    # when the surrounding transaction commits or rolls back.
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})

    prev_hash = db.execute(select(AuditEntry.entry_hash).order_by(AuditEntry.id.desc()).limit(1)).scalar_one_or_none()
    prev_hash = prev_hash or GENESIS_HASH
    entry_id = db.execute(text("SELECT nextval(pg_get_serial_sequence('audit_log', 'id'))")).scalar_one()

    entry = AuditEntry(
        id=entry_id,
        created_at=utcnow(),
        actor_id=actor.id if actor else None,
        actor_email=_clean(actor.email if actor else actor_email, 254) or None,
        action=action,
        document_id=document_id,
        target_user_id=target_user_id,
        detail=_clean(detail, 500),
        prev_hash=prev_hash,
        entry_hash="",
    )
    entry.entry_hash = compute_hash(
        entry.id, entry.created_at, entry.actor_id, entry.actor_email, entry.action,
        entry.document_id, entry.target_user_id, entry.detail, entry.prev_hash,
    )
    db.add(entry)
    db.flush()
    return entry


@dataclass(frozen=True)
class Verification:
    ok: bool
    checked: int
    bad_entry_id: int | None = None
    reason: str = ""


def verify_chain(db: Session) -> Verification:
    """Recompute the whole chain. Reports the first entry that does not fit."""
    expected_prev = GENESIS_HASH
    checked = 0
    rows = db.execute(select(AuditEntry).order_by(AuditEntry.id).execution_options(yield_per=500)).scalars()
    for entry in rows:
        if entry.prev_hash != expected_prev:
            return Verification(False, checked, entry.id, "an earlier entry was changed or removed (links do not match)")
        recomputed = compute_hash(
            entry.id, entry.created_at, entry.actor_id, entry.actor_email, entry.action,
            entry.document_id, entry.target_user_id, entry.detail, entry.prev_hash,
        )
        if recomputed != entry.entry_hash:
            return Verification(False, checked, entry.id, "this entry's contents do not match its hash")
        expected_prev = entry.entry_hash
        checked += 1
    return Verification(True, checked)