"""What MISP and OpenCTI said about a scan's entities (1.247.0)."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update

from argus.storage.db import Database, IntelMatchRow


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _view(row: IntelMatchRow) -> dict[str, Any]:
    data = row.data or {}
    sighted = _aware(row.sighted_at)
    return {
        "id": row.id, "channel_id": row.channel_id, "entity_id": row.entity_id,
        "entity_type": data.get("entity_type", ""), "value": data.get("value", ""), "hits": list(data.get("hits") or []),
        "found_at": _aware(row.found_at).isoformat(),  # type: ignore[union-attr]
        "checked_at": _aware(row.checked_at).isoformat(),  # type: ignore[union-attr]
        "sighted_at": sighted.isoformat() if sighted else None,
    }  # fmt: skip


class IntelMatchRepository:
    def __init__(self, db: Database):
        self.db = db

    async def record(self, *, workspace_id: str, investigation_id: str, channel_id: str,
                     found: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:  # fmt: skip
        """Keep this lookup's matches for one connection: new ones added, known ones refreshed, and those the
        platform no longer knows removed. ``found`` holds ``{entity_id, entity_type, value, hits}``."""
        async with self.db.session() as s, s.begin():
            rows = {r.entity_id: r for r in (await s.scalars(select(IntelMatchRow).where(
                IntelMatchRow.investigation_id == investigation_id, IntelMatchRow.channel_id == channel_id))).all()}  # fmt: skip
            kept: list[IntelMatchRow] = []
            for item in found:
                data = {"entity_type": item["entity_type"], "value": item["value"], "hits": item["hits"]}
                row = rows.pop(item["entity_id"], None)
                if row is None:
                    row = IntelMatchRow(id=f"itm_{secrets.token_hex(8)}", workspace_id=workspace_id,
                                        investigation_id=investigation_id, channel_id=channel_id,
                                        entity_id=item["entity_id"], data=data, found_at=now, checked_at=now)  # fmt: skip
                    s.add(row)
                else:
                    row.data, row.checked_at = data, now
                kept.append(row)
            for gone in rows.values():
                await s.delete(gone)
            await s.flush()
            return [_view(r) for r in kept]

    async def list(self, *, workspace_id: str, investigation_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(IntelMatchRow).where(
                IntelMatchRow.workspace_id == workspace_id, IntelMatchRow.investigation_id == investigation_id)
                .order_by(IntelMatchRow.found_at, IntelMatchRow.id))).all()  # fmt: skip
        return [_view(r) for r in rows]

    async def mark_sighted(self, match_id: str, when: datetime) -> bool:
        """Claim a match's sighting before reporting it; False if it was claimed already (or the match is gone)."""
        async with self.db.session() as s, s.begin():
            result = await s.execute(update(IntelMatchRow).where(
                IntelMatchRow.id == match_id, IntelMatchRow.sighted_at.is_(None)).values(sighted_at=when))  # fmt: skip
            return bool(getattr(result, "rowcount", 0))

    async def unmark_sighted(self, match_id: str) -> None:
        """The sighting couldn't be reported after all: let the next lookup try again."""
        async with self.db.session() as s, s.begin():
            await s.execute(update(IntelMatchRow).where(IntelMatchRow.id == match_id).values(sighted_at=None))
