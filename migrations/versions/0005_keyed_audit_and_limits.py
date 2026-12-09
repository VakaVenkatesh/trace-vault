"""keyed audit hashes, probe and rate_limited actions, rate-limit indexes

Revision ID: 0005
Revises: 0004
"""
from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

OLD_ACTIONS = ("signup", "login", "login_failed", "logout", "upload", "share", "revoke", "view", "download", "delete", "access_denied")
NEW_ACTIONS = OLD_ACTIONS + ("probe", "rate_limited")


def _check(actions):
    return "action in (" + ", ".join(f"'{a}'" for a in actions) + ")"


def upgrade() -> None:
    # Existing rows get version 1 (plain SHA-256), so the chain already stored keeps verifying.
    # A constant default is a catalogue change only, so the append-only triggers are not involved.
    op.add_column("audit_log", sa.Column("hash_version", sa.SmallInteger(), server_default="1", nullable=False))
    op.drop_constraint("ck_audit_log_action", "audit_log", type_="check")
    op.create_check_constraint("ck_audit_log_action", "audit_log", _check(NEW_ACTIONS))
    op.create_index("ix_audit_log_actor_action_created", "audit_log", ["actor_id", "action", "created_at"])
    op.create_index("ix_audit_log_email_action_created", "audit_log", ["actor_email", "action", "created_at"])
    op.create_index("ix_audit_log_action_created", "audit_log", ["action", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_log_action_created", table_name="audit_log")
    op.drop_index("ix_audit_log_email_action_created", table_name="audit_log")
    op.drop_index("ix_audit_log_actor_action_created", table_name="audit_log")
    op.drop_constraint("ck_audit_log_action", "audit_log", type_="check")
    op.create_check_constraint("ck_audit_log_action", "audit_log", _check(OLD_ACTIONS))
    op.drop_column("audit_log", "hash_version")
