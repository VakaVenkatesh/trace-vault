import uuid
from datetime import datetime, timezone

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Index, LargeBinary, SmallInteger, String, Text, Uuid, func, false
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    # Random UUIDs (not 1, 2, 3...) so ids cannot be guessed by counting upwards.
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )


class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # We store only a SHA-256 hash of the cookie value. If the database leaked,
    # the hashes could not be used to impersonate anyone.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Document(Base):
    """Metadata only. The file bytes live in DocumentBlob, so listing documents
    never loads file contents."""

    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    # Declared by the uploader's browser, so UNTRUSTED. Never use it alone to decide how to serve a file.
    content_type: Mapped[str] = mapped_column(String(255), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    # Set when the owner deletes the document (the bytes are removed; this row stays for the audit trail).
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DocumentBlob(Base):
    __tablename__ = "document_blobs"

    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True
    )
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class Grant(Base):
    """One row = one user may open one document at one level.

    Revoking deletes the row. There is no "revoked" flag to forget to check:
    if the row is not there, there is no access.
    """

    __tablename__ = "grants"
    __table_args__ = (CheckConstraint("level in ('view', 'download')", name="ck_grants_level"),)

    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    level: Mapped[str] = mapped_column(String(10), nullable=False)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


AUDIT_ACTIONS = (
    "signup", "login", "login_failed", "logout",
    "upload", "share", "revoke", "view", "download", "delete", "access_denied",
    "probe", "rate_limited",
)


class AuditEntry(Base):
    """One row per security-relevant action. Append-only (database triggers enforce it).

    Each row stores the hash of the row before it (prev_hash) and its own hash
    (entry_hash), so editing or removing any row breaks the chain after it.
    actor_id, document_id and target_user_id are plain values, not foreign keys,
    so the log never depends on other rows still existing.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(
            "action in (" + ", ".join(f"'{a}'" for a in AUDIT_ACTIONS) + ")", name="ck_audit_log_action"
        ),
        # These serve the rate-limit lookups, which read recent entries by user, email or action.
        Index("ix_audit_log_actor_action_created", "actor_id", "action", "created_at"),
        Index("ix_audit_log_email_action_created", "actor_email", "action", "created_at"),
        Index("ix_audit_log_action_created", "action", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    document_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    target_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # 1 = plain SHA-256 (entries written before the key existed), 2 = HMAC-SHA256 keyed with AUDIT_HMAC_KEY
    hash_version: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=2, server_default="1")