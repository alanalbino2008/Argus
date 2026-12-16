"""The Argus Index (1.216.0): captured pages' text, searchable by word

Revision ID: 0062
Revises: 0061
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "index_pages",
        sa.Column(
            "capture_id",
            sa.String(length=32),
            sa.ForeignKey("evidence_captures.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("url_key", sa.String(length=64), nullable=False),
        sa.Column("text_key", sa.String(length=64), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("words", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("indexed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_index_pages_workspace_id", "index_pages", ["workspace_id"])
    op.create_index("ix_index_pages_case_id", "index_pages", ["case_id"])
    op.create_index("ix_index_pages_url", "index_pages", ["workspace_id", "url_key", "captured_at"])
    op.create_table(
        "index_terms",
        sa.Column(
            "capture_id",
            sa.String(length=32),
            sa.ForeignKey("index_pages.capture_id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("term_key", sa.String(length=32), primary_key=True),
        sa.Column("workspace_id", sa.String(length=32), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
    )
    op.create_index("ix_index_terms_term", "index_terms", ["workspace_id", "term_key"])


def downgrade() -> None:
    op.drop_table("index_terms")
    op.drop_table("index_pages")
