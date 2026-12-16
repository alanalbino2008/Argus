"""Knowledge graph matching (1.211.0): merges, decisions and review items

Revision ID: 0058
Revises: 0057
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0058"
down_revision: str | None = "0057"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _workspace() -> sa.Column:
    return sa.Column(
        "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )


def upgrade() -> None:
    with op.batch_alter_table("kg_entities") as batch:
        batch.add_column(sa.Column("merged_into", sa.String(length=32), nullable=True))
        batch.create_foreign_key(
            "fk_kg_entities_merged_into", "kg_entities", ["merged_into"], ["id"], ondelete="SET NULL"
        )
        batch.create_index("ix_kg_entities_merged_into", ["merged_into"])
    op.create_table(
        "kg_merges",
        sa.Column("id", sa.String(length=32), primary_key=True),
        _workspace(),
        sa.Column("kind", sa.String(length=12), nullable=False),
        sa.Column("entity_id", sa.String(length=32), nullable=False),
        sa.Column("into_id", sa.String(length=32), nullable=False),
        sa.Column("moved", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("undone_by", sa.String(length=128), nullable=True),
        sa.Column("undone_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_kg_merges_workspace_id", "kg_merges", ["workspace_id"])
    op.create_index("ix_kg_merges_entity_id", "kg_merges", ["entity_id"])
    op.create_index("ix_kg_merges_into_id", "kg_merges", ["into_id"])
    op.create_table(
        "kg_reviews",
        sa.Column("id", sa.String(length=32), primary_key=True),
        _workspace(),
        sa.Column(
            "entity_id", sa.String(length=32), sa.ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False, unique=True),
        sa.Column("detail", sa.JSON(), nullable=False),
        sa.Column("claim_ids", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("note", sa.String(length=500), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_by", sa.String(length=128), nullable=True),
    )
    op.create_index("ix_kg_reviews_workspace_id", "kg_reviews", ["workspace_id"])
    op.create_index("ix_kg_reviews_entity_id", "kg_reviews", ["entity_id"])
    op.create_index("ix_kg_reviews_status", "kg_reviews", ["status"])


def downgrade() -> None:
    op.drop_table("kg_reviews")
    op.drop_table("kg_merges")
    with op.batch_alter_table("kg_entities") as batch:
        batch.drop_index("ix_kg_entities_merged_into")
        batch.drop_constraint("fk_kg_entities_merged_into", type_="foreignkey")
        batch.drop_column("merged_into")
