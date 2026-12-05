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

from app.models import Document, Grant, User

LEVEL_RANK = {"view": 1, "download": 2}
OWNER_RANK = 2  # the owner can do everything a download grant can


def not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="Not found")


def parse_id(raw: str) -> uuid.UUID:
    """A malformed id is treated exactly like an unknown one."""
    try:
        return uuid.UUID(raw)
    except ValueError:
        raise not_found()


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


def load_access(db: Session, user: User, raw_id: str) -> Access:
    """Work out what this user is to this document, from the live database.

    Raises 404 unless the user is the owner, an admin, or holds a grant.
    Deleted documents do not exist for anyone.
    """
    doc_id = parse_id(raw_id)
    document = db.execute(
        select(Document).where(Document.id == doc_id, Document.deleted_at.is_(None))
    ).scalar_one_or_none()
    if document is None:
        raise not_found()

    is_owner = document.owner_id == user.id
    grant_level = None
    if not is_owner:
        grant_level = db.execute(
            select(Grant.level).where(Grant.document_id == document.id, Grant.user_id == user.id)
        ).scalar_one_or_none()

    if not (is_owner or user.is_admin or grant_level):
        raise not_found()  # a stranger learns nothing, not even that the document exists
    return Access(document=document, is_owner=is_owner, is_admin=user.is_admin, grant_level=grant_level)


def require_content(db: Session, user: User, raw_id: str, needed: str) -> Access:
    """For /view (needed="view") and /download (needed="download")."""
    access = load_access(db, user, raw_id)
    if access.content_rank >= LEVEL_RANK[needed]:
        return access
    if access.content_rank == 1:  # has a view grant, wants more
        raise HTTPException(status_code=403, detail="You only have view access to this document.")
    # an admin with no grant
    raise HTTPException(
        status_code=403,
        detail="Admins can manage sharing, but cannot open file contents unless the document is shared with them.",
    )


def require_manage(db: Session, user: User, raw_id: str) -> Access:
    """For share, revoke and delete: owner or admin only."""
    access = load_access(db, user, raw_id)
    if not access.can_manage:
        raise HTTPException(status_code=403, detail="Only the owner of a document can do this.")
    return access
