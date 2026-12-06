from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.authz import require_audit_access
from app.db import get_db
from app.deps import require_admin, require_user
from app.models import AuditEntry, Document, User
from app.web import render

router = APIRouter()

PAGE_SIZE = 50


def _page_number(raw: str | None) -> int:
    try:
        return max(1, int(raw or "1"))
    except ValueError:
        return 1


def _entries(db: Session, page: int, document_id=None):
    """Newest first. One extra row is fetched to learn whether a next page exists."""
    query = (
        select(AuditEntry, Document.filename, Document.deleted_at)
        .outerjoin(Document, Document.id == AuditEntry.document_id)
        .order_by(AuditEntry.id.desc())
        .limit(PAGE_SIZE + 1)
        .offset((page - 1) * PAGE_SIZE)
    )
    if document_id is not None:
        query = query.where(AuditEntry.document_id == document_id)
    rows = db.execute(query).all()
    return rows[:PAGE_SIZE], len(rows) > PAGE_SIZE


@router.get("/documents/{doc_id}/audit")
def document_audit(
    doc_id: str,
    request: Request,
    page: str | None = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    document = require_audit_access(db, user, doc_id)  # owner or admin only
    number = _page_number(page)
    rows, has_next = _entries(db, number, document.id)
    return render(
        request,
        "audit.html",
        {
            "user": user,
            "title": f"Audit trail: {document.filename}",
            "rows": rows,
            "page": number,
            "has_next": has_next,
            "base_url": f"/documents/{document.id}/audit",
            "show_document": False,
            "back_url": f"/documents/{document.id}" if document.deleted_at is None else "/documents",
            "verification": None,
        },
    )


@router.get("/admin/audit")
def admin_audit(
    request: Request,
    page: str | None = None,
    admin: User = Depends(require_admin),  # 404 for everyone who is not an admin
    db: Session = Depends(get_db),
):
    number = _page_number(page)
    rows, has_next = _entries(db, number)
    return render(
        request,
        "audit.html",
        {
            "user": admin,
            "title": "Audit log",
            "rows": rows,
            "page": number,
            "has_next": has_next,
            "base_url": "/admin/audit",
            "show_document": True,
            "back_url": "/admin/documents",
            "verification": audit.verify_chain(db),
        },
    )
