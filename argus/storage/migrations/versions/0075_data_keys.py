"""Field encryption with customer-managed keys (1.243.0)

* ``data_keys``: wrapped field keys and case keys.
* On PostgreSQL, the encrypted text columns become TEXT: a sealed value is longer than the text it holds, so a
  VARCHAR(n) sized for the text would refuse it. (SQLite doesn't enforce VARCHAR lengths.)
* The indexes on two encrypted columns go: an encrypted value can't be looked up, a long sealed value can pass
  PostgreSQL's limit on an index entry, and the searches on them (``lower(...)``, ``contains``) never used them.

Revision ID: 0075
Revises: 0074
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0075"
down_revision: str | None = "0074"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every encrypted text column with a length, as of this migration: (table, column, length).
SIZED = (
    ("account_watches", "profile_url", 512), ("account_watches", "message", 512), ("alerts", "target", 512),
    ("alerts", "headline", 1024), ("case_access_grants", "reason", 500), ("case_items", "title", 300),
    ("case_plans", "goal", 2000), ("case_questions", "question", 500), ("case_report_drafts", "title", 300),
    ("cases", "title", 200), ("cases", "purpose", 500), ("cases", "legal_hold_note", 500),
    ("cases", "authorization", 300), ("case_tasks", "title", 300), ("data_requests", "label", 300),
    ("data_requests", "note", 2000), ("entities", "value", 2048), ("entities", "label", 2048),
    ("evidence_captures", "url", 2048), ("evidence_captures", "title", 300), ("evidence_captures", "note", 1000),
    ("evidence_custody", "detail", 500), ("investigations", "target", 512), ("kg_entities", "value", 2048),
    ("kg_entities", "label", 2048), ("kg_keys", "sealed", 600), ("kg_merges", "reason", 500),
    ("kg_reviews", "note", 500), ("monitors", "target", 512), ("monitors", "purpose", 500),
    ("playbook_runs", "seed", 500), ("reports", "target", 512), ("report_schedules", "target", 512),
    ("subjects", "name", 300), ("user_notifications", "excerpt", 300),
)  # fmt: skip


def upgrade() -> None:
    op.create_table(
        "data_keys",
        sa.Column("id", sa.String(length=16), nullable=False),
        sa.Column("purpose", sa.String(length=8), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=16), nullable=False),
        sa.Column("kek", sa.String(length=512), nullable=False),
        sa.Column("wrapped", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("case_id"),
    )
    op.create_index("ix_data_keys_purpose_state", "data_keys", ["purpose", "state"])
    op.drop_index("ix_investigations_target", table_name="investigations")
    op.drop_index("ix_entities_type_value", table_name="entities")
    op.create_index("ix_entities_type", "entities", ["type"])
    if op.get_bind().dialect.name == "postgresql":
        for table, column, length in SIZED:
            op.alter_column(table, column, type_=sa.Text(), existing_type=sa.String(length=length))


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table, column, length in SIZED:  # (fails if a longer, encrypted, value is stored: decrypt first)
            op.alter_column(table, column, type_=sa.String(length=length), existing_type=sa.Text())
    op.drop_index("ix_entities_type", table_name="entities")
    op.create_index("ix_entities_type_value", "entities", ["type", "value"])
    op.create_index("ix_investigations_target", "investigations", ["target"])
    op.drop_index("ix_data_keys_purpose_state", table_name="data_keys")
    op.drop_table("data_keys")
