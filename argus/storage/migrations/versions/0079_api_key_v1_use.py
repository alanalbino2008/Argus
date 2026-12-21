"""When each API key last used a v1 route that v2 replaces (1.252.0)

* ``api_keys.v1_used_at``: so ``argus --check-upgrade`` can name the integrations to move before v1 routes are
  retired.

Revision ID: 0079
Revises: 0078
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0079"
down_revision: str | None = "0078"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("api_keys") as batch:
        batch.add_column(sa.Column("v1_used_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("api_keys") as batch:
        batch.drop_column("v1_used_at")
