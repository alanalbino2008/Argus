"""Closing a workspace: when its customer asked, who asked, and when its data is deleted

Revision ID: 0049
Revises: 0048
Create Date: 2026-12-03
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0049"
down_revision: str | None = "0048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("workspaces") as batch:
        batch.add_column(sa.Column("closing_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("closing_by", sa.String(length=320), nullable=True))
        batch.add_column(sa.Column("delete_after", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_workspaces_delete_after", "workspaces", ["delete_after"])


def downgrade() -> None:
    op.drop_index("ix_workspaces_delete_after", table_name="workspaces")
    with op.batch_alter_table("workspaces") as batch:
        batch.drop_column("delete_after")
        batch.drop_column("closing_by")
        batch.drop_column("closing_at")
