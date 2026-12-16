"""The Certificate Transparency follower (1.214.0): the logs it reads, and what it found for brand watches

Revision ID: 0060
Revises: 0059
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0060"
down_revision: str | None = "0059"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _watch() -> sa.Column:
    return sa.Column(
        "watch_id", sa.String(length=32), sa.ForeignKey("brand_watches.id", ondelete="CASCADE"), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        "ct_logs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("operator", sa.String(length=100), nullable=False),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("url", sa.String(length=500), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("interval_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("followed", sa.Boolean(), nullable=False),
        sa.Column("position", sa.BigInteger(), nullable=False),
        sa.Column("tree_size", sa.BigInteger(), nullable=False),
        sa.Column("reached_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("covers_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("errors", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.String(length=300), nullable=False),
        sa.Column("wait_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("entries_read", sa.BigInteger(), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "ct_watches",
        sa.Column(
            "watch_id", sa.String(length=32), sa.ForeignKey("brand_watches.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "ct_hits",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        _watch(),
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=253), nullable=False),
        sa.Column("cert_key", sa.String(length=64), nullable=False),
        sa.Column("issuer", sa.String(length=300), nullable=False),
        sa.Column("not_before", sa.String(length=40), nullable=False),
        sa.Column("log_id", sa.String(length=64), nullable=False),
        sa.Column("entry", sa.BigInteger(), nullable=False),
        sa.Column("logged_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ux_ct_hits", "ct_hits", ["watch_id", "name", "cert_key"], unique=True)
    op.create_index("ix_ct_hits_watch", "ct_hits", ["watch_id", "id"])
    op.create_index("ix_ct_hits_workspace_id", "ct_hits", ["workspace_id"])
    op.create_index("ix_ct_hits_created_at", "ct_hits", ["created_at"])


def downgrade() -> None:
    op.drop_table("ct_hits")
    op.drop_table("ct_watches")
    op.drop_table("ct_logs")
