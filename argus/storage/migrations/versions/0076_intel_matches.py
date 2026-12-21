"""Threat-intelligence platform matches (1.247.0)

* ``intel_matches``: entities of a scan that a MISP or OpenCTI connection already knows, what it said, and when
  Argus reported the sighting back.

Revision ID: 0076
Revises: 0075
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0076"
down_revision: str | None = "0075"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_matches",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("investigation_id", sa.String(length=64), nullable=False),
        sa.Column("channel_id", sa.String(length=32), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("found_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sighted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["channel_id"], ["notification_channels.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_intel_matches_workspace_id", "intel_matches", ["workspace_id"])
    op.create_index("ux_intel_matches", "intel_matches", ["investigation_id", "channel_id", "entity_id"], unique=True)


def downgrade() -> None:
    op.drop_index("ux_intel_matches", table_name="intel_matches")
    op.drop_index("ix_intel_matches_workspace_id", table_name="intel_matches")
    op.drop_table("intel_matches")
