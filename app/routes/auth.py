from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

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


def _redirect_with_session(db: Session, user: User) -> RedirectResponse:
    token = create_session(db, user)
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
        return render(request, "signup.html", {"error": error, "email": email}, status_code=400)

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
    # AUDIT (Step 4): record "signup" here, in the same transaction.
    return _redirect_with_session(db, user)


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
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    ok = verify_password(password, user.password_hash if user else None)
    if not ok or user is None:
        # AUDIT (Step 4): record a failed login here.
        return render(request, "login.html", {"error": GENERIC_LOGIN_ERROR, "email": email}, status_code=400)
    # AUDIT (Step 4): record a successful login here, in the same transaction.
    return _redirect_with_session(db, user)


@router.post("/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request, db: Session = Depends(get_db)):
    destroy_session(db, request.cookies.get(COOKIE_NAME))
    db.commit()
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/")
    return response
