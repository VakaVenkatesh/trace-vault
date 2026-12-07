from fastapi import APIRouter, Depends, Form, Request
from datetime import timedelta

from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.config import settings
from app.db import get_db
from app.deps import current_user
from app.models import AuditEntry, User, utcnow
from app.security import (
    hash_password,
    is_valid_email,
    normalise_email,
    password_problem,
    verify_password,
)
from app.sessions import COOKIE_NAME, create_session, destroy_session
from app.web import render, verify_csrf

router = APIRouter()

GENERIC_LOGIN_ERROR = "Incorrect email or password."
THROTTLE_ERROR = "Too many failed login attempts. Wait 15 minutes and try again."
MAX_FAILED_LOGINS = 10
FAILED_LOGIN_WINDOW = timedelta(minutes=15)


def too_many_failed_logins(db: Session, email: str) -> bool:
    """True when this account name has 10 failed logins in the last 15 minutes
    (counting only failures since its last successful login).

    Uses the audit trail itself, so it needs no extra table. Counting by the typed
    email means unknown emails are throttled exactly like real ones.
    """
    email = audit.actor_email_key(email)  # match the stored form, and never send a NUL byte to the database
    since = utcnow() - FAILED_LOGIN_WINDOW
    last_success = db.execute(
        select(func.max(AuditEntry.created_at)).where(AuditEntry.action == "login", AuditEntry.actor_email == email)
    ).scalar_one()
    if last_success is not None and last_success > since:
        since = last_success
    failures = db.execute(
        select(func.count())
        .select_from(AuditEntry)
        .where(AuditEntry.action == "login_failed", AuditEntry.actor_email == email, AuditEntry.created_at > since)
    ).scalar_one()
    return failures >= MAX_FAILED_LOGINS


def _redirect_with_session(db: Session, user: User, old_token: str | None) -> RedirectResponse:
    destroy_session(db, old_token)  # a new login ends any session this browser already held
    token = create_session(db, user)  # always a brand-new random token, never one supplied by the browser
    db.commit()
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(
        COOKIE_NAME,
        token,
        httponly=True,  # JavaScript cannot read it
        samesite="lax",  # not sent on cross-site POSTs
        secure=settings.cookie_secure,  # HTTPS only when deployed
        max_age=settings.session_absolute_hours * 3600,
        path="/",
    )
    return response


@router.get("/signup")
def signup_form(request: Request, user: User | None = Depends(current_user)):
    if user:
        return RedirectResponse("/", status_code=303)
    return render(request, "signup.html")


@router.post("/signup", dependencies=[Depends(verify_csrf)])
def signup(
    request: Request,
    email: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    email = normalise_email(email)
    error = None
    if not is_valid_email(email):
        error = "Enter a valid email address."
    else:
        error = password_problem(password)
    if error:
        shown = email if is_valid_email(email) else ""
        return render(request, "signup.html", {"error": error, "email": shown}, status_code=400)

    user = User(email=email, password_hash=hash_password(password), is_admin=False)
    db.add(user)
    try:
        db.flush()  # the unique constraint on email is the real duplicate check
    except IntegrityError:
        db.rollback()
        return render(
            request,
            "signup.html",
            {"error": "An account with this email already exists.", "email": email},
            status_code=400,
        )
    audit.record(db, "signup", actor=user)
    return _redirect_with_session(db, user, request.cookies.get(COOKIE_NAME))


@router.get("/login")
def login_form(request: Request, user: User | None = Depends(current_user)):
    if user:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html")


@router.post("/login", dependencies=[Depends(verify_csrf)])
def login(
    request: Request,
    email: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    email = normalise_email(email)
    shown = email if is_valid_email(email) else ""
    if too_many_failed_logins(db, email):
        # Blocked attempts are not written to the audit trail, so an attacker cannot
        # use them to grow the log; the failures that caused the block are already there.
        response = render(request, "login.html", {"error": THROTTLE_ERROR, "email": shown}, status_code=429)
        response.headers["Retry-After"] = str(int(FAILED_LOGIN_WINDOW.total_seconds()))
        return response
    # An address that cannot be valid is never sent to the database; it simply fails like any wrong login.
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none() if is_valid_email(email) else None
    ok = verify_password(password, user.password_hash if user else None)
    if not ok or user is None:
        audit.record(
            db, "login_failed", actor=user, actor_email=email,
            detail="reason=bad_password" if user else "reason=unknown_email",
        )
        db.commit()
        return render(request, "login.html", {"error": GENERIC_LOGIN_ERROR, "email": shown}, status_code=400)
    audit.record(db, "login", actor=user)
    return _redirect_with_session(db, user, request.cookies.get(COOKIE_NAME))


@router.post("/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request, user: User | None = Depends(current_user), db: Session = Depends(get_db)):
    if user is not None:
        audit.record(db, "logout", actor=user)
    destroy_session(db, request.cookies.get(COOKIE_NAME))
    db.commit()
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/")
    return response