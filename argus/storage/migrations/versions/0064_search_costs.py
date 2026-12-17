"""What each search cost (1.221.0): outbound requests, paid lookups and lookups answered locally, per scan

Revision ID: 0064
Revises: 0063
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "search_costs",
        sa.Column("investigation_id", sa.String(length=64), primary_key=True),
        sa.Column("workspace_id", sa.String(length=32), server_default="ws_default", nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_seconds", sa.Float(), nullable=False),
        sa.Column("requests", sa.Integer(), nullable=False),
        sa.Column("retries", sa.Integer(), nullable=False),
        sa.Column("throttled", sa.Integer(), nullable=False),
        sa.Column("paid", sa.Integer(), nullable=False),
        sa.Column("local", sa.Integer(), nullable=False),
        sa.Column("api", sa.Integer(), nullable=False),
        sa.Column("detail", sa.JSON(), nullable=False),
    )
    op.create_index("ix_search_costs_ws_finished", "search_costs", ["workspace_id", "finished_at"])
    op.create_index("ix_search_costs_finished_at", "search_costs", ["finished_at"])


def downgrade() -> None:
    op.drop_index("ix_search_costs_finished_at", table_name="search_costs")
    op.drop_index("ix_search_costs_ws_finished", table_name="search_costs")
    op.drop_table("search_costs")
