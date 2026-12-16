"""Which scans are in which cases, as plain ids (1.210.0)

Filled from the cases' scan items by the server the first time it's needed (their details may be encrypted,
which a migration can't read), and kept in step from then on.

Revision ID: 0057
Revises: 0056
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0057"
down_revision: str | None = "0056"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "case_scans",
        sa.Column(
            "item_id", sa.String(length=32), sa.ForeignKey("case_items.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("case_id", sa.String(length=32), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column(
            "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("investigation_id", sa.String(length=32), nullable=False),
    )
    op.create_index("ix_case_scans_case_id", "case_scans", ["case_id"])
    op.create_index("ix_case_scans_workspace_id", "case_scans", ["workspace_id"])
    op.create_index("ix_case_scans_investigation_id", "case_scans", ["investigation_id"])


def downgrade() -> None:
    op.drop_table("case_scans")
