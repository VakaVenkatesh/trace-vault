import hashlib

from fastapi import APIRouter, Depends, File, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.authz import Access, load_access, require_content
from app.db import get_db
from app.deps import require_user
from app.files import (
    MAX_UPLOAD_BYTES,
    clean_content_type,
    clean_filename,
    content_disposition,
    human_size,
    sniff_inline_type,
)
from app.models import Document, DocumentBlob, Grant, User
from app.web import render, verify_csrf

router = APIRouter()

# Fixed messages only. We never put request text into a message, so nothing can be injected.
MESSAGES = {
    "uploaded": "Document uploaded. It is private until you share it.",
    "shared": "If that account exists, it now has access at the level you chose.",
    "revoked": "Access revoked. It takes effect immediately.",
    "deleted": "Document deleted.",
}

# Content is never cached by browsers or proxies, so a revoked user cannot be
# served a stale copy.
NO_CACHE = {"Cache-Control": "no-store, private"}


def _documents_context(db: Session, user: User) -> dict:
    owned = (
        db.execute(
            select(Document)
            .where(Document.owner_id == user.id, Document.deleted_at.is_(None))
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )
    shared = db.execute(
        select(Document, Grant.level, User.email)
        .join(Grant, Grant.document_id == Document.id)
        .join(User, User.id == Document.owner_id)
        .where(Grant.user_id == user.id, Document.deleted_at.is_(None))
        .order_by(Grant.granted_at.desc())
    ).all()
    return {
        "user": user,
        "owned": owned,
        "shared": shared,
        "human_size": human_size,
        "max_mb": MAX_UPLOAD_BYTES // (1024 * 1024),
    }


@router.get("/documents")
def my_documents(
    request: Request,
    msg: str | None = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    ctx = _documents_context(db, user)
    ctx["message"] = MESSAGES.get(msg or "")
    return render(request, "documents.html", ctx)


@router.post("/documents/upload", dependencies=[Depends(verify_csrf)])
def upload(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    data = file.file.read(MAX_UPLOAD_BYTES + 1)  # +1 so we can tell "exactly at the limit" from "over it"
    error = None
    if len(data) == 0:
        error = "That file is empty."
    elif len(data) > MAX_UPLOAD_BYTES:
        error = f"File is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
    if error:
        ctx = _documents_context(db, user)
        ctx["error"] = error
        return render(request, "documents.html", ctx, status_code=400)

    document = Document(
        owner_id=user.id,  # always the logged-in user, never taken from the form
        filename=clean_filename(file.filename),
        content_type=clean_content_type(file.content_type),
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )
    db.add(document)
    db.flush()  # assigns document.id
    db.add(DocumentBlob(document_id=document.id, data=data))
    audit.record(
        db, "upload", actor=user, document_id=document.id, detail=f"filename={document.filename} size={document.size}"
    )
    db.commit()
    return RedirectResponse("/documents?msg=uploaded", status_code=303)


def render_detail(
    request: Request,
    db: Session,
    user: User,
    access: Access,
    message: str | None = None,
    error: str | None = None,
    status_code: int = 200,
):
    doc = access.document
    grants = []
    if access.can_manage:  # only owner/admin may see who else has access
        grants = db.execute(
            select(Grant, User).join(User, User.id == Grant.user_id).where(Grant.document_id == doc.id).order_by(User.email)
        ).all()
    return render(
        request,
        "document.html",
        {
            "user": user,
            "doc": doc,
            "owner_email": db.get(User, doc.owner_id).email,
            "access": access,
            "grants": grants,
            "message": message,
            "error": error,
            "human_size": human_size,
        },
        status_code=status_code,
    )


@router.get("/documents/{doc_id}")
def document_page(
    doc_id: str,
    request: Request,
    msg: str | None = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    access = load_access(db, user, doc_id)  # 404 for strangers
    return render_detail(request, db, user, access, message=MESSAGES.get(msg or ""))


@router.get("/documents/{doc_id}/view")
def view_document(
    doc_id: str,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    access = require_content(db, user, doc_id, "view")
    blob = db.get(DocumentBlob, access.document.id)
    if blob is None:
        from app.authz import not_found

        raise not_found()
    kind = sniff_inline_type(blob.data)
    audit.record(
        db, "view", actor=user, document_id=access.document.id,
        detail=f"served={'inline' if kind else 'preview_unavailable'}",
    )
    db.commit()
    if kind is None:
        return render(
            request,
            "preview_unavailable.html",
            {"user": user, "doc": access.document, "can_download": access.content_rank >= 2},
        )
    return Response(
        blob.data,
        headers={
            "Content-Type": kind,  # decided from the real bytes, never from the upload's claim
            "Content-Disposition": content_disposition("inline", access.document.filename),
            **NO_CACHE,
        },
    )


@router.get("/documents/{doc_id}/download")
def download_document(
    doc_id: str,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    access = require_content(db, user, doc_id, "download")  # 403 for view-only users
    blob = db.get(DocumentBlob, access.document.id)
    if blob is None:
        from app.authz import not_found

        raise not_found()
    audit.record(db, "download", actor=user, document_id=access.document.id)
    db.commit()
    return Response(
        blob.data,
        headers={
            "Content-Type": "application/octet-stream",  # always a plain download, never rendered
            "Content-Disposition": content_disposition("attachment", access.document.filename),
            **NO_CACHE,
        },
    )