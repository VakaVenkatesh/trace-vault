from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_admin
from app.files import human_size
from app.models import Document, User
from app.web import render

router = APIRouter()


@router.get("/admin/documents")
def admin_documents(
    request: Request,
    admin: User = Depends(require_admin),  # 404 for everyone who is not an admin
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(Document, User.email)
        .join(User, User.id == Document.owner_id)
        .where(Document.deleted_at.is_(None))
        .order_by(Document.created_at.desc())
    ).all()
    return render(request, "admin_documents.html", {"user": admin, "rows": rows, "human_size": human_size})
