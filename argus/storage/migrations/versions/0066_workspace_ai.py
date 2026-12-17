"""AI per workspace: opt-in and a monthly budget (1.229.0)

Workspaces that have already used the AI analyst keep it on; every other workspace starts with it off.

Revision ID: 0066
Revises: 0065
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "workspace_ai",
        sa.Column("workspace_id", sa.String(length=32), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("monthly_budget_usd", sa.Float(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=128), nullable=True),
    )
    op.execute(
        "INSERT INTO workspace_ai (workspace_id, enabled, updated_at, updated_by) "
        "SELECT w.id, TRUE, CURRENT_TIMESTAMP, 'upgrade to 1.229.0' FROM workspaces w "
        "WHERE EXISTS (SELECT 1 FROM ai_usage u WHERE u.workspace_id = w.id)"
    )


def downgrade() -> None:
    op.drop_table("workspace_ai")
