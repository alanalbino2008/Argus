"""users: Argus's own accounts (password, names, email verification), an authenticator app for every
account, and per-account lock-out; sessions: the sign-in stage, the last code, an authenticator being set up

Revision ID: 0045
Revises: 0044
Create Date: 2026-12-02
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0045"
down_revision: str | None = "0044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

USER_COLUMNS: list[sa.Column] = [
    sa.Column("password_hash", sa.String(length=255), nullable=True),
    sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("first_name", sa.String(length=80), nullable=True),
    sa.Column("last_name", sa.String(length=80), nullable=True),
    sa.Column("preferred_name", sa.String(length=80), nullable=True),
    sa.Column("totp_sealed", sa.Text(), nullable=True),
    sa.Column("totp_last_counter", sa.Integer(), nullable=False, server_default="-1"),
    sa.Column("recovery_hashes", sa.JSON(), nullable=True),
    sa.Column("mfa_enrolled_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("failed_logins", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
]
SESSION_COLUMNS: list[sa.Column] = [
    sa.Column("stage", sa.String(length=16), nullable=False, server_default="full"),
    sa.Column("mfa_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("pending_sealed", sa.Text(), nullable=True),
]


def upgrade() -> None:
    # Plain ADD COLUMNs: SQLite batch rebuilds of a table with cascading children lose rows (see 1.93.1).
    for column in USER_COLUMNS:
        op.add_column("users", column)
    for column in SESSION_COLUMNS:
        op.add_column("sessions", column)


def downgrade() -> None:
    with op.batch_alter_table("sessions") as batch:
        for column in SESSION_COLUMNS:
            batch.drop_column(column.name)
    with op.batch_alter_table("users") as batch:
        for column in USER_COLUMNS:
            batch.drop_column(column.name)
