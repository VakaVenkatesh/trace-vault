from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.sessions import COOKIE_NAME, load_user


def current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    return load_user(db, request.cookies.get(COOKIE_NAME))


def require_user(user: User | None = Depends(current_user)) -> User:
    if user is None:
        # 303 sends the browser to the login page
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=404, detail="Not found")  # admin pages do not exist for others
    return user