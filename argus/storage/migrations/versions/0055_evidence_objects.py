"""Evidence files can live in object storage (1.206.0): their bytes are then not in the database

Revision ID: 0055
Revises: 0054
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0055"
down_revision: str | None = "0054"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("evidence_files") as batch:
        batch.alter_column("data", existing_type=sa.LargeBinary(), nullable=True)
        batch.add_column(sa.Column("object_key", sa.String(length=200), nullable=True))
        batch.create_index("ix_evidence_files_object_key", ["object_key"], unique=True)


def downgrade() -> None:
    stored = op.get_bind().scalar(sa.text("SELECT COUNT(*) FROM evidence_files WHERE object_key IS NOT NULL"))
    if stored:
        raise RuntimeError(
            f"{stored} evidence file(s) are in object storage: move them back to the database first "
            "(ARGUS_EVIDENCE_STORE=database, then Owner console → Evidence storage → Move)"
        )
    with op.batch_alter_table("evidence_files") as batch:
        batch.drop_index("ix_evidence_files_object_key")
        batch.drop_column("object_key")
        batch.alter_column("data", existing_type=sa.LargeBinary(), nullable=False)
