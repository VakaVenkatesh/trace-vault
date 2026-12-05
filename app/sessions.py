"""Server-side sessions.

The browser holds a random token in an HttpOnly cookie. The database holds the
hash of that token. Deleting the row logs the user out everywhere, instantly.
"""
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import User, UserSession, utcnow
from app.security import hash_token, new_session_token

COOKIE_NAME = "tv_session"


def create_session(db: Session, user: User) -> str:
    """Create a session row and return the raw token to put in the cookie."""
    token = new_session_token()
    now = utcnow()
    db.add(
        UserSession(
            user_id=user.id,
            token_hash=hash_token(token),
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(hours=settings.session_absolute_hours),
        )
    )
    return token


def load_user(db: Session, token: str | None) -> User | None:
    """Return the logged-in user for this cookie value, or None.

    A session dies when EITHER the absolute lifetime or the idle limit passes.
    """
    if not token:
        return None
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.token_hash == hash_token(token))
    ).first()
    if row is None:
        return None
    session, user = row
    now = utcnow()
    idle_limit = session.last_seen_at + timedelta(minutes=settings.session_idle_minutes)
    if now >= session.expires_at or now >= idle_limit:
        db.delete(session)
        db.commit()
        return None
    session.last_seen_at = now
    db.commit()
    return user


def destroy_session(db: Session, token: str | None) -> None:
    if not token:
        return
    session = db.execute(
        select(UserSession).where(UserSession.token_hash == hash_token(token))
    ).scalar_one_or_none()
    if session is not None:
        db.delete(session)
