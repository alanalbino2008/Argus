"""Message Batches of a case's documents (1.232.0): what was sent, where the batch is, and its checked answers."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select, update

from argus.storage.db import AiBatchRow, Database

STALE = timedelta(minutes=10)  # a collection that long unfinished was interrupted: another process may take it


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


def _batch(row: AiBatchRow, *, results: bool = True) -> dict[str, Any]:
    out = {"id": row.id, "workspace_id": row.workspace_id, "case_id": row.case_id, "kind": row.kind,
           "to": row.target or None, "status": row.status, "model": row.model, "documents": row.documents or [],
           "counts": row.counts or {}, "error": row.error or None, "created_by": row.created_by,
           "created_at": _iso(row.created_at), "checked_at": _iso(row.checked_at), "ended_at": _iso(row.ended_at),
           "credits": int((row.charge or {}).get("charged") or 0), "batch_ref": row.batch_ref}  # fmt: skip
    if results:
        out["results"] = row.results
    return out


class AiBatchRepository:
    def __init__(self, db: Database):
        self.db = db

    async def create(self, *, workspace_id: str, case_id: str, kind: str, to: str, batch_ref: str, model: str,
                     documents: list[dict[str, Any]], charge: dict[str, Any] | None, by: str) -> dict[str, Any]:  # fmt: skip
        row = AiBatchRow(id=f"ab_{secrets.token_hex(8)}", workspace_id=workspace_id, case_id=case_id, kind=kind,
                         target=to[:40], status="submitted", batch_ref=batch_ref[:128], model=model[:100],
                         documents=documents, results=None, counts={"processing": len(documents)}, charge=charge,
                         error="", created_by=by[:128], created_at=_now())  # fmt: skip
        async with self.db.session() as s, s.begin():
            s.add(row)
        return _batch(row)

    async def get(self, batch_id: str, case_id: str | None = None) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(AiBatchRow, batch_id)
        if row is None or (case_id is not None and row.case_id != case_id):
            return None
        return _batch(row)

    async def for_case(self, case_id: str, limit: int = 20) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(AiBatchRow).where(AiBatchRow.case_id == case_id)
                                    .order_by(AiBatchRow.created_at.desc()).limit(limit))).all()  # fmt: skip
        return [_batch(r, results=False) for r in rows]

    async def pending(self, limit: int = 50) -> list[dict[str, Any]]:
        """Batches still waiting for Anthropic, longest unchecked first."""
        async with self.db.session() as s:
            rows = (await s.scalars(select(AiBatchRow).where(AiBatchRow.status == "submitted")
                                    .order_by(AiBatchRow.checked_at.asc().nulls_first()).limit(limit))).all()  # fmt: skip
        return [_batch(r, results=False) for r in rows]

    async def checked(self, batch_id: str, counts: dict[str, Any]) -> None:
        async with self.db.session() as s, s.begin():
            await s.execute(update(AiBatchRow).where(AiBatchRow.id == batch_id, AiBatchRow.status == "submitted")
                            .values(counts=counts, checked_at=_now()))  # fmt: skip

    async def claim(self, batch_id: str) -> bool:
        """Take an ended batch to collect its answers; False if another process has it (or it was collected)."""
        now = _now()
        async with self.db.session() as s, s.begin():
            result = await s.execute(
                update(AiBatchRow)
                .where(AiBatchRow.id == batch_id,
                       or_(AiBatchRow.status == "submitted",
                           (AiBatchRow.status == "collecting") & (AiBatchRow.checked_at < now - STALE)))
                .values(status="collecting", checked_at=now)
            )  # fmt: skip
        return bool(getattr(result, "rowcount", 0))

    async def release(self, batch_id: str, error: str) -> None:
        """A collection that failed: back to waiting, to try again."""
        async with self.db.session() as s, s.begin():
            await s.execute(update(AiBatchRow).where(AiBatchRow.id == batch_id, AiBatchRow.status == "collecting")
                            .values(status="submitted", error=error[:500]))  # fmt: skip

    async def charge_of(self, batch_id: str) -> dict[str, Any] | None:
        """The credits taken for a batch (account, charged, from_allowance), to give back failures' share."""
        async with self.db.session() as s:
            row = await s.get(AiBatchRow, batch_id)
        return dict(row.charge) if row is not None and row.charge else None

    async def finish(self, batch_id: str, *, status: str, results: list[dict[str, Any]] | None,
                     counts: dict[str, Any], error: str = "") -> None:  # fmt: skip
        async with self.db.session() as s, s.begin():
            row = await s.get(AiBatchRow, batch_id, with_for_update=True)
            if row is None:
                return
            row.status, row.results, row.counts, row.error = status, results, counts, error[:500]
            row.ended_at = row.checked_at = _now()
