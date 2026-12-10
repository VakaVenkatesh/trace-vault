from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit, throttle
from app.config import settings
from app.db import get_db
from app.deps import current_user
from app.models import User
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
    confirm_password: str = Form(""),
    db: Session = Depends(get_db),
):
    throttle.check_signup_limit(db)
    email = normalise_email(email)
    error = None
    if not is_valid_email(email):
        error = "Enter a valid email address."
    else:
        error = password_problem(password)
        if error is None and password != confirm_password:
            error = "The two passwords do not match."
    if error:
        shown = email if is_valid_email(email) else ""
        return render(request, "signup.html", {"error": error, "email": shown}, status_code=400)

    if db.execute(select(User.id).where(User.email == email)).first() is not None:
        # Checked before the (slow) password hashing, so repeated duplicates cost almost nothing.
        return render(
            request,
            "signup.html",
            {"error": "An account with this email already exists.", "email": email},
            status_code=400,
        )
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
    wait = throttle.login_wait_seconds(db, email)
    if wait:
        # Blocked attempts are not written to the audit trail, so an attacker cannot
        # use them to grow the log; the failures that caused the block are already there.
        waiting = f"{wait} seconds" if wait < 60 else f"{-(-wait // 60)} minutes"
        message = f"Too many failed login attempts for this account. Try again in about {waiting}."
        response = render(request, "login.html", {"error": message, "email": shown}, status_code=429)
        response.headers["Retry-After"] = str(wait)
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