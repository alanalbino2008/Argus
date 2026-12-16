"""An index for the knowledge graph's change feed (1.213.0)

The feed reads a workspace's claims in the order they were learned: (workspace, created_at, id).

Revision ID: 0059
Revises: 0058
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0059"
down_revision: str | None = "0058"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index("ix_kg_claims_feed", "kg_claims", ["workspace_id", "created_at", "id"])


def downgrade() -> None:
    op.drop_index("ix_kg_claims_feed", table_name="kg_claims")
