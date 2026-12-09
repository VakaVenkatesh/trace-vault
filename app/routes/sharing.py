import uuid

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session
from sqlalchemy import select

from app import audit, throttle
from app.authz import LEVEL_RANK, require_manage
from app.db import get_db
from app.deps import require_user
from app.models import Document, DocumentBlob, Grant, User, utcnow
from app.routes.documents import render_detail
from app.security import is_valid_email, normalise_email
from app.web import render, verify_csrf

router = APIRouter()


@router.post("/documents/{doc_id}/share", dependencies=[Depends(verify_csrf)])
def share(
    doc_id: str,
    request: Request,
    email: str = Form(""),
    level: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    throttle.check_share_limit(db, user)
    access = require_manage(db, user, doc_id, "share")  # owner or admin only
    if level not in LEVEL_RANK:
        return render_detail(request, db, user, access, error="Choose view or download.", status_code=400)

    typed = normalise_email(email)
    target = (
        db.execute(select(User).where(User.email == typed)).scalar_one_or_none() if is_valid_email(typed) else None
    )
    outcome = "no_such_user"
    if target is not None and target.id == access.document.owner_id:
        outcome = "owner_already_has_access"
    elif target is not None:
        # One row per (document, user). Sharing again simply updates the level.
        now = utcnow()
        db.execute(
            pg_insert(Grant)
            .values(document_id=access.document.id, user_id=target.id, level=level, granted_at=now)
            .on_conflict_do_update(index_elements=[Grant.document_id, Grant.user_id], set_={"level": level, "granted_at": now})
        )
        outcome = "granted"
    audit.record(
        db, "share", actor=user, document_id=access.document.id,
        target_user_id=target.id if target else None,
        detail=f"outcome={outcome} level={level} target={typed[:254]}",
    )
    # The HTTP answer is identical whether the email is unknown, the owner's own, or a real grantee,
    # so it cannot be used to find out which emails have accounts.
    db.commit()
    return RedirectResponse(f"/documents/{access.document.id}?msg=shared", status_code=303)


@router.post("/documents/{doc_id}/revoke", dependencies=[Depends(verify_csrf)])
def revoke(
    doc_id: str,
    request: Request,
    user_id: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    access = require_manage(db, user, doc_id, "revoke")
    try:
        target_id = uuid.UUID(user_id)
    except ValueError:
        return render_detail(request, db, user, access, error="Unknown user.", status_code=400)
    # Deleting the row IS the revocation. The next request from that user finds no grant.
    removed = db.execute(
        delete(Grant).where(Grant.document_id == access.document.id, Grant.user_id == target_id)
    ).rowcount
    revoked_user = db.get(User, target_id)
    audit.record(
        db, "revoke", actor=user, document_id=access.document.id, target_user_id=target_id,
        detail=f"outcome={'revoked' if removed else 'no_grant'} target={revoked_user.email if revoked_user else 'unknown'}",
    )
    db.commit()
    return RedirectResponse(f"/documents/{access.document.id}?msg=revoked", status_code=303)


@router.get("/documents/{doc_id}/delete")
def confirm_delete(
    doc_id: str,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    access = require_manage(db, user, doc_id, "delete")
    return render(request, "confirm_delete.html", {"user": user, "doc": access.document})


@router.post("/documents/{doc_id}/delete", dependencies=[Depends(verify_csrf)])
def delete_document(
    doc_id: str,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    access = require_manage(db, user, doc_id, "delete")
    doc = access.document
    # Remove the bytes and every grant. The documents row stays as a tombstone
    # (deleted_at set) so the audit trail can still refer to it.
    db.execute(delete(DocumentBlob).where(DocumentBlob.document_id == doc.id))
    db.execute(delete(Grant).where(Grant.document_id == doc.id))
    db.get(Document, doc.id).deleted_at = utcnow()
    audit.record(db, "delete", actor=user, document_id=doc.id, detail=f"filename={doc.filename}")
    db.commit()
    return RedirectResponse("/documents?msg=deleted", status_code=303)