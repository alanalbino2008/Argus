"""Workspaces as customers: personal or business details, and the billing account each one pays through."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from argus.storage.db import Database, WorkspaceBillingRow

ADDRESS_FIELDS = ("line1", "line2", "city", "region", "postcode", "country")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _row(row: WorkspaceBillingRow) -> dict[str, Any]:
    return {
        "workspace_id": row.workspace_id,
        "owner_user_id": row.owner_user_id,
        "account_id": row.account_id,
        "account_type": row.account_type,
        "business_name": row.business_name,
        "address": dict(row.address or {}),
        "tax_id": row.tax_id,
    }


class WorkspaceBillingRepository:
    def __init__(self, db: Database):
        self.db = db

    async def get(self, workspace_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(WorkspaceBillingRow, workspace_id)
        return _row(row) if row else None

    async def owned_by(self, user_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.execute(select(WorkspaceBillingRow).where(
                WorkspaceBillingRow.owner_user_id == user_id))).scalars().all()  # fmt: skip
        return [_row(r) for r in rows]

    async def by_account(self, account_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.execute(select(WorkspaceBillingRow).where(
                WorkspaceBillingRow.account_id == account_id))).scalars().all()  # fmt: skip
        return [_row(r) for r in rows]

    async def ensure(self, workspace_id: str, owner_user_id: str) -> dict[str, Any]:
        """The workspace's customer record, created (personal, no plan yet) on first use."""
        async with self.db.session() as s, s.begin():
            row = await s.get(WorkspaceBillingRow, workspace_id)
            if row is None:
                row = WorkspaceBillingRow(workspace_id=workspace_id, owner_user_id=owner_user_id,
                                          account_type="personal", created_at=_now(), updated_at=_now())  # fmt: skip
                s.add(row)
                await s.flush()
            return _row(row)

    async def update(self, workspace_id: str, **changes: Any) -> dict[str, Any] | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(WorkspaceBillingRow, workspace_id)
            if row is None:
                return None
            for key, value in changes.items():
                setattr(row, key, value)
            row.updated_at = _now()
            await s.flush()
            return _row(row)


__all__ = ["ADDRESS_FIELDS", "WorkspaceBillingRepository"]
