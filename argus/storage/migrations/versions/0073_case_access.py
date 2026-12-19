"""Need-to-know access (1.241.0): a lawful basis on cases, workspace case policies, break-glass grants

Revision ID: 0073
Revises: 0072
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0073"
down_revision: str | None = "0072"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("cases") as batch:
        batch.add_column(sa.Column("lawful_basis", sa.String(length=32), nullable=True))
    op.create_table(
        "case_policies",
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("require_basis", sa.String(length=16), nullable=False),
        sa.Column("break_glass", sa.Boolean(), nullable=False),
        sa.Column("break_glass_hours", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("workspace_id"),
    )
    op.create_table(
        "case_access_grants",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("who", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_by", sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_case_access_grants_who", "case_access_grants", ["workspace_id", "who", "expires_at"])
    op.create_index("ix_case_access_grants_case", "case_access_grants", ["case_id", "granted_at"])


def downgrade() -> None:
    op.drop_index("ix_case_access_grants_case", table_name="case_access_grants")
    op.drop_index("ix_case_access_grants_who", table_name="case_access_grants")
    op.drop_table("case_access_grants")
    op.drop_table("case_policies")
    with op.batch_alter_table("cases") as batch:
        batch.drop_column("lawful_basis")
