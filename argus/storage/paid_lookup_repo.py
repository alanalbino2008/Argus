"""Paid lookups: each lookup in a source that charges per lookup, counted against a workspace's monthly limit."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, delete, func, or_, select, update

from argus.storage.db import Database, PaidLookupRow

STALE = timedelta(hours=1)  # a reservation never settled (the server stopped mid-request) stops counting


def month_start(now: datetime | None = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


class PaidLookupRepository:
    def __init__(self, db: Database):
        self.db = db

    def _counted(self, workspace_id: str, provider: str, now: datetime) -> Any:
        return and_(PaidLookupRow.workspace_id == workspace_id, PaidLookupRow.provider == provider,
                    PaidLookupRow.created_at >= month_start(now),
                    or_(PaidLookupRow.status == "charged", PaidLookupRow.created_at >= now - STALE))  # fmt: skip

    async def used(self, workspace_id: str, provider: str, now: datetime | None = None) -> int:
        """Lookups this month: charged, plus any still in progress."""
        now = now or datetime.now(timezone.utc)
        async with self.db.session() as s:
            q = select(func.count(PaidLookupRow.id)).where(self._counted(workspace_id, provider, now))
            return int((await s.execute(q)).scalar() or 0)

    async def reserve(self, workspace_id: str, provider: str, limit: int, now: datetime | None = None) -> str | None:
        """Reserve one lookup; None when the month's ``limit`` is reached (0: no limit). The reservation is
        written first and counted after, so two searches at once can never both take the last lookup."""
        now = now or datetime.now(timezone.utc)
        lookup_id = f"pl_{secrets.token_hex(8)}"
        async with self.db.session() as s, s.begin():
            s.add(PaidLookupRow(id=lookup_id, workspace_id=workspace_id, provider=provider[:32], status="reserved",
                                created_at=now))  # fmt: skip
        if limit > 0 and await self.used(workspace_id, provider, now) > limit:
            await self.settle(lookup_id, charged=False)
            return None
        return lookup_id

    async def settle(self, lookup_id: str, *, charged: bool) -> None:
        """After the request: kept when the source charged for it, gone when it did not."""
        async with self.db.session() as s, s.begin():
            if charged:
                await s.execute(update(PaidLookupRow).where(PaidLookupRow.id == lookup_id).values(status="charged"))
            else:
                await s.execute(delete(PaidLookupRow).where(PaidLookupRow.id == lookup_id))

    async def month(self, provider: str, now: datetime | None = None) -> dict[str, Any]:
        """This month's charged lookups: the total and the workspaces that used most."""
        since = month_start(now)
        where = and_(PaidLookupRow.provider == provider, PaidLookupRow.status == "charged",
                     PaidLookupRow.created_at >= since)  # fmt: skip
        async with self.db.session() as s:
            total = int((await s.execute(select(func.count(PaidLookupRow.id)).where(where))).scalar() or 0)
            top = (await s.execute(select(PaidLookupRow.workspace_id, func.count(PaidLookupRow.id)).where(where)
                                   .group_by(PaidLookupRow.workspace_id)
                                   .order_by(func.count(PaidLookupRow.id).desc()).limit(10))).all()  # fmt: skip
        return {"since": since.isoformat(), "total": total,
                "workspaces": [{"workspace_id": r[0], "lookups": int(r[1])} for r in top]}  # fmt: skip
