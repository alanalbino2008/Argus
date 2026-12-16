"""DNS history (1.215.0): every DNS answer Argus saw for a workspace, with when it was first and last seen

Revision ID: 0061
Revises: 0060
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "dns_history",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column(
            "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("investigation_id", sa.String(length=64), nullable=False),
        sa.Column("name_key", sa.String(length=64), nullable=False),
        sa.Column("value_key", sa.String(length=64), nullable=False),
        sa.Column("zone_key", sa.String(length=64), nullable=False),
        sa.Column("rtype", sa.String(length=8), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("seen", sa.Integer(), nullable=False),
        sa.Column("ttl", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
    )
    op.create_index(
        "ux_dns_history",
        "dns_history",
        ["workspace_id", "investigation_id", "name_key", "rtype", "value_key"],
        unique=True,
    )
    op.create_index("ix_dns_history_name", "dns_history", ["workspace_id", "name_key"])
    op.create_index("ix_dns_history_value", "dns_history", ["workspace_id", "value_key"])
    op.create_index("ix_dns_history_zone", "dns_history", ["workspace_id", "zone_key"])
    op.create_index("ix_dns_history_investigation_id", "dns_history", ["investigation_id"])
    op.create_index("ix_dns_history_last_seen", "dns_history", ["last_seen"])


def downgrade() -> None:
    op.drop_table("dns_history")
