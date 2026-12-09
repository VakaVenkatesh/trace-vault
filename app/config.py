"""All configuration comes from environment variables (12-factor style).

Nothing secret is ever written in code. Locally the values come from a
git-ignored .env file; on Render they come from its environment settings.
"""
import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()  # does not override variables that are already set


def _normalise_db_url(url: str) -> str:
    # Neon/Render hand out "postgresql://..." (or the old "postgres://...").
    # SQLAlchemy needs to be told to use the psycopg 3 driver.
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    secret_key: str
    audit_hmac_key: str
    cookie_secure: bool
    admin_email: str
    admin_password: str
    session_absolute_hours: int
    session_idle_minutes: int

    @staticmethod
    def from_env() -> "Settings":
        database_url = os.environ.get("DATABASE_URL", "")
        if not database_url:
            raise RuntimeError("DATABASE_URL is not set (see .env.example)")
        secret_key = os.environ.get("SECRET_KEY", "")
        if len(secret_key) < 32:
            # Fail loudly at startup rather than run with a weak signing key.
            raise RuntimeError("SECRET_KEY must be set and at least 32 characters long")
        audit_hmac_key = os.environ.get("AUDIT_HMAC_KEY", "")
        if len(audit_hmac_key) < 32:
            # The audit chain is keyed with this. Refuse to start rather than write unkeyed entries.
            raise RuntimeError("AUDIT_HMAC_KEY must be set and at least 32 characters long")
        return Settings(
            database_url=_normalise_db_url(database_url),
            secret_key=secret_key,
            audit_hmac_key=audit_hmac_key,
            cookie_secure=_bool("COOKIE_SECURE", True),  # secure unless explicitly turned off
            admin_email=os.environ.get("ADMIN_EMAIL", "").strip().lower(),
            admin_password=os.environ.get("ADMIN_PASSWORD", ""),
            session_absolute_hours=int(os.environ.get("SESSION_ABSOLUTE_HOURS", "8")),
            session_idle_minutes=int(os.environ.get("SESSION_IDLE_MINUTES", "60")),
        )


settings = Settings.from_env()