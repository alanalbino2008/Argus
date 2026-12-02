"""Your details and plans: when a person confirmed their details, and each signed-up workspace's customer
details (personal or business, name and address) and billing account

Revision ID: 0047
Revises: 0046
Create Date: 2026-12-02
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0047"
down_revision: str | None = "0046"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("details_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "workspace_billing",
        sa.Column(
            "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("owner_user_id", sa.String(length=32), nullable=True),
        sa.Column(
            "account_id",
            sa.String(length=32),
            sa.ForeignKey("subscriber_accounts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("account_type", sa.String(length=16), nullable=False, server_default="personal"),
        sa.Column("business_name", sa.String(length=200), nullable=True),
        sa.Column("address", sa.JSON(), nullable=True),
        sa.Column("tax_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_workspace_billing_owner_user_id", "workspace_billing", ["owner_user_id"])
    op.create_index("ix_workspace_billing_account_id", "workspace_billing", ["account_id"])


def downgrade() -> None:
    op.drop_index("ix_workspace_billing_account_id", table_name="workspace_billing")
    op.drop_index("ix_workspace_billing_owner_user_id", table_name="workspace_billing")
    op.drop_table("workspace_billing")
    with op.batch_alter_table("users") as batch:
        batch.drop_column("details_at")
