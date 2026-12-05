from fastapi import APIRouter, Depends, File, Request, UploadFile
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_user
from app.files import MAX_UPLOAD_BYTES, clean_content_type, clean_filename, human_size
from app.models import Document, DocumentBlob, User
from app.web import render, verify_csrf
import hashlib

router = APIRouter()

# Fixed messages only. We never put request text into a message, so nothing can be injected.
MESSAGES = {"uploaded": "Document uploaded. It is private until you share it."}


@router.get("/documents")
def my_documents(
    request: Request,
    msg: str | None = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    owned = (
        db.execute(
            select(Document)
            .where(Document.owner_id == user.id, Document.deleted_at.is_(None))
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )
    return render(
        request,
        "documents.html",
        {
            "user": user,
            "owned": owned,
            "shared": [],  # filled in Step 3, once sharing exists
            "message": MESSAGES.get(msg or ""),
            "human_size": human_size,
            "max_mb": MAX_UPLOAD_BYTES // (1024 * 1024),
        },
    )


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
        owned = (
            db.execute(
                select(Document)
                .where(Document.owner_id == user.id, Document.deleted_at.is_(None))
                .order_by(Document.created_at.desc())
            )
            .scalars()
            .all()
        )
        return render(
            request,
            "documents.html",
            {
                "user": user,
                "owned": owned,
                "shared": [],
                "error": error,
                "human_size": human_size,
                "max_mb": MAX_UPLOAD_BYTES // (1024 * 1024),
            },
            status_code=400,
        )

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
    # AUDIT (Step 4): record "upload" here, in the same transaction.
    db.commit()
    return RedirectResponse("/documents?msg=uploaded", status_code=303)
