"""Paid lookups: each lookup in a source that charges per lookup, for a workspace's monthly limit

Revision ID: 0050
Revises: 0049
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0050"
down_revision: str | None = "0049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "paid_lookups",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="reserved"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_paid_lookups_workspace", "paid_lookups", ["workspace_id", "provider", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_paid_lookups_workspace", table_name="paid_lookups")
    op.drop_table("paid_lookups")
