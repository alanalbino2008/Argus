"""The workspace knowledge graph (1.208.0): lookup keys, entities and claims

Revision ID: 0056
Revises: 0055
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0056"
down_revision: str | None = "0055"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "kg_keys",
        sa.Column(
            "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("sealed", sa.String(length=600), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "kg_entities",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column(
            "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("lookup", sa.String(length=64), nullable=False),
        sa.Column("scope", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("label", sa.String(length=2048), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_kg_entities_workspace_id", "kg_entities", ["workspace_id"])
    op.create_index("ux_kg_entities_key", "kg_entities", ["workspace_id", "type", "lookup", "scope"], unique=True)
    op.create_table(
        "kg_claims",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column(
            "workspace_id", sa.String(length=32), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "subject_id", sa.String(length=32), sa.ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("predicate", sa.String(length=64), nullable=False),
        sa.Column(
            "object_id", sa.String(length=32), sa.ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=True
        ),
        sa.Column(
            "investigation_id",
            sa.String(length=64),
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("source_module", sa.String(length=64), nullable=False),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_from", sa.String(length=10), nullable=True),
        sa.Column("valid_to", sa.String(length=10), nullable=True),
        sa.Column("reliability", sa.String(length=1), nullable=False, server_default=""),
        sa.Column("credibility", sa.String(length=1), nullable=False, server_default=""),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_kg_claims_workspace_id", "kg_claims", ["workspace_id"])
    op.create_index("ix_kg_claims_subject_id", "kg_claims", ["subject_id"])
    op.create_index("ix_kg_claims_object_id", "kg_claims", ["object_id"])
    op.create_index("ix_kg_claims_investigation_id", "kg_claims", ["investigation_id"])


def downgrade() -> None:
    op.drop_table("kg_claims")
    op.drop_table("kg_entities")
    op.drop_table("kg_keys")
