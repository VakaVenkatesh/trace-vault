from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.web import render

router = APIRouter()


@router.get("/")
def home(request: Request, user: User | None = Depends(current_user)):
    if user:
        return RedirectResponse("/documents", status_code=303)
    return render(request, "home.html", {"user": user})


@router.get("/ping")
def ping():
    """Liveness check that never touches the database.

    Render's health check and the keep-warm monitor call this, so they do not
    wake the (scale-to-zero) database and use up its free compute hours.
    """
    return {"status": "ok"}


@router.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    """Used by Render to check the app is up. Also proves the database answers."""
    db.execute(text("SELECT 1"))
    return {"status": "ok"}