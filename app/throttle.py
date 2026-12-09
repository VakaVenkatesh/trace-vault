"""Rate limits, computed from the audit trail itself.

Every limit counts recent audit entries, so the counts survive restarts and
deploys and need no extra table. Limits are per account or per user, never per
IP address, because behind Render's proxy the client address cannot be trusted
to identify one visitor.

A request refused by a limit is NOT written to the audit trail (so refusals
cannot be used to grow the log). Instead one `rate_limited` entry is written the
first time a limit is hit in each window.
"""
import math
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.models import AuditEntry, User, utcnow

# Failed logins: counted per account name (the typed email) over a rolling window.
LOGIN_WINDOW = timedelta(minutes=30)
LOGIN_TIERS = ((10, 900), (8, 300), (5, 30))  # (failures so far, seconds to wait after the latest failure)

SHARE_LIMIT, SHARE_WINDOW = 60, timedelta(hours=1)  # shares per user
DENIED_LIMIT, DENIED_WINDOW = 60, timedelta(minutes=10)  # refused requests on real documents, per user
SIGNUP_LIMIT, SIGNUP_WINDOW = 30, timedelta(minutes=10)  # signups across the whole site
PROBE_LOG_CAP, PROBE_WINDOW = 20, timedelta(hours=1)  # unknown-id probes written to the log, per user


class TooManyRequests(HTTPException):
    def __init__(self, retry_after: int, detail: str = "Too many requests. Please wait and try again."):
        super().__init__(status_code=429, detail=detail, headers={"Retry-After": str(max(1, retry_after))})
        self.retry_after = max(1, retry_after)


def _recent(db: Session, action: str, since, *, actor_id=None, actor_none=False):
    """(count, oldest created_at) of this action's entries since `since`."""
    query = select(func.count(), func.min(AuditEntry.created_at)).where(
        AuditEntry.action == action, AuditEntry.created_at > since
    )
    if actor_id is not None:
        query = query.where(AuditEntry.actor_id == actor_id)
    if actor_none:
        query = query.where(AuditEntry.actor_id.is_(None))
    return db.execute(query).one()


def _retry_after(oldest, window: timedelta) -> int:
    if oldest is None:
        return 1
    return math.ceil((oldest + window - utcnow()).total_seconds())


def note_rate_limited(db: Session, kind: str, *, actor: User | None, detail: str) -> None:
    """Write ONE `rate_limited` entry per kind, per user, per hour."""
    since = utcnow() - timedelta(hours=1)
    query = select(func.count()).where(
        AuditEntry.action == "rate_limited", AuditEntry.created_at > since, AuditEntry.detail.like(f"kind={kind} %")
    )
    query = query.where(AuditEntry.actor_id == actor.id) if actor else query.where(AuditEntry.actor_id.is_(None))
    if db.execute(query).scalar_one() == 0:
        audit.record(db, "rate_limited", actor=actor, detail=f"kind={kind} {detail}")
        db.commit()


# ------------------------------------------------------------------ login

def login_wait_seconds(db: Session, email_key: str) -> int:
    """Seconds this account name must still wait before another login attempt (0 = go ahead).

    Progressive: 5 failures -> wait 30 s after the latest one, 8 -> 5 min, 10 -> 15 min.
    Only failures since the last successful login count, so one success resets it.
    """
    email_key = audit.actor_email_key(email_key)  # the stored form; never sends a NUL byte to the database
    since = utcnow() - LOGIN_WINDOW
    last_success = db.execute(
        select(func.max(AuditEntry.created_at)).where(AuditEntry.action == "login", AuditEntry.actor_email == email_key)
    ).scalar_one()
    if last_success is not None and last_success > since:
        since = last_success
    failures, last_failure = db.execute(
        select(func.count(), func.max(AuditEntry.created_at)).where(
            AuditEntry.action == "login_failed", AuditEntry.actor_email == email_key, AuditEntry.created_at > since
        )
    ).one()
    wait = next((seconds for threshold, seconds in LOGIN_TIERS if failures >= threshold), 0)
    if not wait or last_failure is None:
        return 0
    remaining = (last_failure + timedelta(seconds=wait) - utcnow()).total_seconds()
    return max(0, math.ceil(remaining))


# ------------------------------------------------------------------ other limits

def check_share_limit(db: Session, user: User) -> None:
    count, oldest = _recent(db, "share", utcnow() - SHARE_WINDOW, actor_id=user.id)
    if count >= SHARE_LIMIT:
        note_rate_limited(db, "share", actor=user, detail=f"limit={SHARE_LIMIT}/hour")
        raise TooManyRequests(_retry_after(oldest, SHARE_WINDOW), "You have shared too many times in the last hour.")


def check_signup_limit(db: Session) -> None:
    count, oldest = _recent(db, "signup", utcnow() - SIGNUP_WINDOW)
    if count >= SIGNUP_LIMIT:
        note_rate_limited(db, "signup", actor=None, detail=f"limit={SIGNUP_LIMIT}/10min site-wide")
        raise TooManyRequests(_retry_after(oldest, SIGNUP_WINDOW), "Too many new accounts were created just now. Try again in a few minutes.")


def check_refused_limit(db: Session, user: User) -> None:
    """Called when a request on a real document is about to be refused."""
    count, oldest = _recent(db, "access_denied", utcnow() - DENIED_WINDOW, actor_id=user.id)
    if count >= DENIED_LIMIT:
        note_rate_limited(db, "refused", actor=user, detail=f"limit={DENIED_LIMIT}/10min")
        raise TooManyRequests(_retry_after(oldest, DENIED_WINDOW), "Too many refused requests. Slow down and try again later.")


def probe_log_has_room(db: Session, user: User) -> bool:
    count, _ = _recent(db, "probe", utcnow() - PROBE_WINDOW, actor_id=user.id)
    return count < PROBE_LOG_CAP
