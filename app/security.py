"""Password hashing, session tokens and CSRF tokens.

Everything security-sensitive that is not a database query lives here, so it
is easy to read and to explain.
"""
import hashlib
import hmac
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import settings

_hasher = PasswordHasher()  # Argon2id with the library's recommended defaults
# Verifying against this when the email is unknown keeps login timing similar
# for "no such user" and "wrong password".
_DUMMY_HASH = _hasher.hash("not-a-real-password")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
MAX_PASSWORD_LEN = 128  # stops absurdly long inputs being used to burn CPU


def normalise_email(raw: str) -> str:
    return raw.strip().lower()


def is_valid_email(email: str) -> bool:
    # Control characters are refused outright. PostgreSQL cannot store a NUL byte in text,
    # so letting one reach a query would crash the request.
    return len(email) <= 254 and _CONTROL_CHARS.search(email) is None and EMAIL_RE.match(email) is not None


def password_problem(password: str) -> str | None:
    """Return a message if the password breaks the rule, else None.

    Rule: at least 8 characters, with at least one letter and one digit.
    """
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if len(password) > MAX_PASSWORD_LEN:
        return f"Password must be at most {MAX_PASSWORD_LEN} characters."
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Password must contain at least one letter and one digit."
    return None


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Constant-ish time check. Pass None when the user does not exist."""
    try:
        _hasher.verify(password_hash or _DUMMY_HASH, password)
        return password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ---- session tokens -------------------------------------------------------

def new_session_token() -> str:
    return secrets.token_urlsafe(32)  # 256 bits from the OS random source


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---- CSRF (signed double-submit) -----------------------------------------
# A random value lives in an HttpOnly cookie. Each form carries
# HMAC(secret, cookie value). A forged cross-site request can send the cookie
# but cannot compute the matching form value without our secret key.

def new_csrf_cookie_value() -> str:
    return secrets.token_urlsafe(32)


def csrf_form_token(cookie_value: str) -> str:
    return hmac.new(settings.secret_key.encode(), cookie_value.encode(), hashlib.sha256).hexdigest()


def csrf_is_valid(cookie_value: str | None, form_token: str | None) -> bool:
    if not cookie_value or not form_token:
        return False
    return hmac.compare_digest(csrf_form_token(cookie_value), form_token)