"""The audit trail: writing entries and verifying the hash chain.

record() is called INSIDE the same database transaction as the action it
describes. If the action fails and rolls back, its audit entry rolls back too;
if the action commits, so does the entry. That is how every action gets exactly
one entry, with no gaps.
"""
import hashlib
import hmac
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AUDIT_ACTIONS, AuditEntry, User, utcnow

GENESIS_HASH = "0" * 64
_LOCK_KEY = 7314001  # arbitrary number identifying "the audit chain" for Postgres advisory locks
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value: str | None, limit: int) -> str:
    return _CONTROL.sub(" ", value or "")[:limit]


def clean_text(value: str | None, limit: int) -> str:
    """Control characters replaced, length capped. For any text that goes into the log."""
    return _clean(value, limit)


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
    version: int = 2,
) -> str:
    """Hash over every field of the entry plus the previous entry's hash.

    Version 1 is plain SHA-256 (entries written before the key existed).
    Version 2 is HMAC-SHA256 with AUDIT_HMAC_KEY, so someone who can write to the
    database but does not have the key cannot recompute a valid hash.
    """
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
    data = payload.encode()
    if version == 1:
        return hashlib.sha256(data).hexdigest()
    if version == 2:
        return hmac.new(settings.audit_hmac_key.encode(), data, hashlib.sha256).hexdigest()
    raise ValueError(f"unknown hash version: {version}")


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
        hash_version=2,
    )
    entry.entry_hash = compute_hash(
        entry.id, entry.created_at, entry.actor_id, entry.actor_email, entry.action,
        entry.document_id, entry.target_user_id, entry.detail, entry.prev_hash, entry.hash_version,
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
    keyed: int = 0  # how many of the verified entries are protected by the secret key


def verify_chain(db: Session) -> Verification:
    """Recompute the whole chain. Reports the first entry that does not fit.

    Entries run from plain SHA-256 (version 1) to keyed (version 2) and never back,
    so a keyed entry cannot be quietly turned into an unkeyed one in the middle of the log.
    """
    expected_prev = GENESIS_HASH
    checked = 0
    keyed = 0
    last_version = 1
    rows = db.execute(select(AuditEntry).order_by(AuditEntry.id).execution_options(yield_per=500)).scalars()
    for entry in rows:
        if entry.prev_hash != expected_prev:
            return Verification(False, checked, entry.id, "an earlier entry was changed or removed (links do not match)", keyed)
        if entry.hash_version not in (1, 2) or entry.hash_version < last_version:
            return Verification(False, checked, entry.id, "this entry's hash version was changed", keyed)
        recomputed = compute_hash(
            entry.id, entry.created_at, entry.actor_id, entry.actor_email, entry.action,
            entry.document_id, entry.target_user_id, entry.detail, entry.prev_hash, entry.hash_version,
        )
        if not hmac.compare_digest(recomputed, entry.entry_hash):
            return Verification(False, checked, entry.id, "this entry's contents do not match its hash", keyed)
        expected_prev = entry.entry_hash
        last_version = entry.hash_version
        checked += 1
        keyed += entry.hash_version == 2
    return Verification(True, checked, keyed=keyed)