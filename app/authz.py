"""THE authorisation code. Every route that touches a document goes through here.

Rules (decided with the project owner):
  * Owner: full access to contents and to sharing/revoking/deleting.
  * Grantee: contents only, at the level granted ("view" or "download").
  * Admin: may share, revoke and delete any document, but may NOT open its
    contents unless it is shared with them like anyone else (least privilege).
  * Everyone else: the document does not exist. They get the same 404 a
    made-up id gets, so ids cannot be probed.
  * Nothing is cached: every request reads the live database rows, so a
    revoke takes effect on the very next request.
"""
import uuid
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, throttle
from app.models import Document, Grant, User

LEVEL_RANK = {"view": 1, "download": 2}
OWNER_RANK = 2  # the owner can do everything a download grant can


def not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="Not found")


def probe(db: Session, user: User, raw_id: str, attempt: str):
    """A logged-in user named a document that does not exist (or a malformed id).

    The answer is the same plain 404 as ever. The attempt is written to the audit trail,
    but only the first 20 per user per hour; after that one `rate_limited` summary entry
    is written and further probes are no longer recorded, so guessing cannot flood the log.
    """
    if throttle.probe_log_has_room(db, user):
        audit.record(db, "probe", actor=user, detail=f"attempt={attempt} id={audit.clean_text(raw_id, 64)}")
        db.commit()
    else:
        throttle.note_rate_limited(
            db, "probe", actor=user, detail=f"cap={throttle.PROBE_LOG_CAP}/hour, further unknown-id requests are not recorded"
        )
    raise not_found()


def deny(db: Session, user: User, document: Document, attempt: str, reason: str, status: int, message: str):
    """Record the refused attempt (it is a security-relevant event), then refuse.

    Only requests naming a document that really exists are recorded; random or
    malformed ids are not, so guessing cannot fill the log with junk entries.
    The entry is committed here because the request is about to end with an error.
    Past 60 refusals in 10 minutes, a user gets 429 and nothing more is written.
    """
    throttle.check_refused_limit(db, user)
    audit.record(
        db, "access_denied", actor=user, document_id=document.id, detail=f"attempt={attempt} reason={reason}"
    )
    db.commit()
    raise HTTPException(status_code=status, detail=message)


@dataclass(frozen=True)
class Access:
    document: Document
    is_owner: bool
    is_admin: bool
    grant_level: str | None  # "view", "download" or None

    @property
    def content_rank(self) -> int:
        """0 = no right to the bytes, 1 = view, 2 = download or owner."""
        if self.is_owner:
            return OWNER_RANK
        return LEVEL_RANK.get(self.grant_level or "", 0)

    @property
    def can_manage(self) -> bool:
        return self.is_owner or self.is_admin


def load_access(db: Session, user: User, raw_id: str, attempt: str = "open") -> Access:
    """Work out what this user is to this document, from the live database.

    Raises 404 unless the user is the owner, an admin, or holds a grant.
    Deleted documents do not exist for anyone.
    """
    try:
        doc_id = uuid.UUID(raw_id)
    except ValueError:
        probe(db, user, raw_id, attempt)
    document = db.execute(
        select(Document).where(Document.id == doc_id, Document.deleted_at.is_(None))
    ).scalar_one_or_none()
    if document is None:
        probe(db, user, raw_id, attempt)

    is_owner = document.owner_id == user.id
    grant_level = None
    if not is_owner:
        grant_level = db.execute(
            select(Grant.level).where(Grant.document_id == document.id, Grant.user_id == user.id)
        ).scalar_one_or_none()

    if not (is_owner or user.is_admin or grant_level):
        # a stranger learns nothing, not even that the document exists
        deny(db, user, document, attempt, "not_shared", 404, "Not found")
    return Access(document=document, is_owner=is_owner, is_admin=user.is_admin, grant_level=grant_level)


def require_content(db: Session, user: User, raw_id: str, needed: str) -> Access:
    """For /view (needed="view") and /download (needed="download")."""
    access = load_access(db, user, raw_id, attempt=needed)
    if access.content_rank >= LEVEL_RANK[needed]:
        return access
    if access.content_rank == 1:  # has a view grant, wants more
        deny(db, user, access.document, needed, "view_only", 403, "You only have view access to this document.")
    # an admin with no grant
    deny(
        db, user, access.document, needed, "admin_no_grant", 403,
        "Admins can manage sharing, but cannot open file contents unless the document is shared with them.",
    )


def require_manage(db: Session, user: User, raw_id: str, attempt: str) -> Access:
    """For share, revoke and delete: owner or admin only. `attempt` names the action, for the audit trail."""
    access = load_access(db, user, raw_id, attempt=attempt)
    if not access.can_manage:
        deny(db, user, access.document, attempt, "not_owner", 403, "Only the owner of a document can do this.")
    return access


def require_audit_access(db: Session, user: User, raw_id: str) -> Document:
    """For a document's audit trail: owner or admin only. Works for deleted documents too,
    because the history of a deleted document must stay readable."""
    try:
        doc_id = uuid.UUID(raw_id)
    except ValueError:
        probe(db, user, raw_id, "audit")
    document = db.execute(select(Document).where(Document.id == doc_id)).scalar_one_or_none()
    if document is None:
        probe(db, user, raw_id, "audit")
    if not (document.owner_id == user.id or user.is_admin):
        deny(db, user, document, "audit", "not_owner", 404, "Not found")
    return document