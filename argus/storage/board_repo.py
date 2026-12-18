"""A case's board (1.236.0): leads to follow and tasks to do, as cards in columns, each with who has it and by when.

A card is in one column (:data:`STATUSES`) at a position. Moving a card names its new column and its place there;
the column is numbered again from 1, so positions never drift. A card can be about something in the case (an item
or a piece of evidence), which the board shows and the linked views can select.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from argus.storage.db import CaseTaskRow, Database

KINDS = ("lead", "task")
STATUSES = ("todo", "doing", "done", "dropped")
MAX_TASKS = 1000  # per case
MAX_TITLE = 300
MAX_BODY = 4000
FIELDS = {"kind", "title", "body", "assignee", "due_on", "target_type", "target_id"}


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


def _task(row: CaseTaskRow) -> dict[str, Any]:
    about = {"type": row.target_type, "id": row.target_id} if row.target_type and row.target_id else None
    return {"id": row.id, "case_id": row.case_id, "kind": row.kind, "title": row.title, "body": row.body,
            "status": row.status, "assignee": row.assignee, "due_on": row.due_on, "about": about,
            "position": row.position, "created_by": row.created_by, "created_at": _iso(row.created_at),
            "updated_at": _iso(row.updated_at), "done_at": _iso(row.done_at)}  # fmt: skip


class BoardLimit(ValueError):
    pass


class BoardRepository:
    def __init__(self, db: Database):
        self.db = db

    async def _changed(self, case_id: str) -> None:
        signals = getattr(self.db, "signals", None)
        if signals is not None:
            await signals.publish("case", {"id": case_id, "what": "board"})

    async def tasks(self, case_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseTaskRow).where(CaseTaskRow.case_id == case_id)
                                    .order_by(CaseTaskRow.status, CaseTaskRow.position, CaseTaskRow.created_at))).all()  # fmt: skip
        return [_task(r) for r in rows]

    async def get(self, task_id: str, case_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(CaseTaskRow, task_id)
        return _task(row) if row is not None and row.case_id == case_id else None

    async def create(self, *, workspace_id: str, case_id: str, by: str, kind: str, title: str, body: str = "",
                     assignee: str | None = None, due_on: str | None = None, target_type: str | None = None,
                     target_id: str | None = None, status: str = "todo") -> dict[str, Any]:  # fmt: skip
        moment = _now()
        async with self.db.session() as s, s.begin():
            count = await s.scalar(select(func.count()).select_from(CaseTaskRow).where(CaseTaskRow.case_id == case_id))
            if (count or 0) >= MAX_TASKS:
                raise BoardLimit(f"A case's board holds at most {MAX_TASKS} cards")
            last = await s.scalar(select(func.max(CaseTaskRow.position)).where(CaseTaskRow.case_id == case_id,
                                                                               CaseTaskRow.status == status))  # fmt: skip
            row = CaseTaskRow(id=f"tk_{secrets.token_hex(8)}", workspace_id=workspace_id, case_id=case_id, kind=kind,
                              title=title[:MAX_TITLE], body=body[:MAX_BODY], status=status, assignee=assignee,
                              due_on=due_on, target_type=target_type, target_id=target_id,
                              position=float(last or 0) + 1, created_by=by[:128], created_at=moment,
                              updated_at=moment, done_at=moment if status == "done" else None)  # fmt: skip
            s.add(row)
            out = _task(row)
        await self._changed(case_id)
        return out

    async def update(self, task_id: str, case_id: str, *, changes: dict[str, Any], status: str | None = None,
                     index: int | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:  # fmt: skip
        """Change a card's fields, and move it (to ``status``, at ``index`` in that column, 0 = top; the end when
        no index is given). Returns the card after and before the change."""
        moment = _now()
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseTaskRow, task_id)
            if row is None or row.case_id != case_id:
                return None
            before = _task(row)
            for key, value in changes.items():
                if key in FIELDS:
                    setattr(row, key, value)
            moving = (status is not None and status != row.status) or index is not None
            if moving:
                column = status or row.status
                others = list((await s.scalars(select(CaseTaskRow).where(
                    CaseTaskRow.case_id == case_id, CaseTaskRow.status == column, CaseTaskRow.id != task_id,
                ).order_by(CaseTaskRow.position, CaseTaskRow.created_at))).all())  # fmt: skip
                at = len(others) if index is None else max(0, min(index, len(others)))
                others.insert(at, row)
                for n, card in enumerate(others, start=1):
                    card.position = float(n)
                if column != row.status:
                    row.done_at = moment if column == "done" else None
                    row.status = column
            row.updated_at = moment
            out = _task(row)
        await self._changed(case_id)
        return out, before

    async def delete(self, task_id: str, case_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseTaskRow, task_id)
            if row is None or row.case_id != case_id:
                return None
            out = _task(row)
            await s.delete(row)
        await self._changed(case_id)
        return out

    async def version(self, case_id: str) -> str:
        async with self.db.session() as s:
            count, latest = (await s.execute(select(func.count(), func.max(CaseTaskRow.updated_at))
                                             .where(CaseTaskRow.case_id == case_id))).one()  # fmt: skip
        return f"{count}:{_iso(latest) or ''}"
