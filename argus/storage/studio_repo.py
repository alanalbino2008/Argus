"""Report drafts written in the report studio (1.238.0); see :mod:`argus.reports.studio`.

Saves are compare-and-swap on the draft's version: a save made to an older version is refused with the draft as it
is now (:class:`StaleDraft`), on SQLite as on PostgreSQL.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update

from argus.storage.db import CaseReportDraftRow, Database

MAX_DRAFTS = 50  # per case
FIELDS = ("title", "blocks", "redactions")


class DraftLimit(ValueError):
    pass


class StaleDraft(Exception):
    def __init__(self, current: dict[str, Any]):
        super().__init__("Someone else saved this report since you opened it")
        self.current = current


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


def _draft(row: CaseReportDraftRow) -> dict[str, Any]:
    return {"id": row.id, "case_id": row.case_id, "title": row.title, "template": row.template,
            "blocks": list(row.blocks or []), "redactions": list(row.redactions or []), "version": row.version,
            "created_by": row.created_by, "created_at": _iso(row.created_at), "updated_by": row.updated_by,
            "updated_at": _iso(row.updated_at)}  # fmt: skip


class StudioRepository:
    def __init__(self, db: Database):
        self.db = db

    async def drafts(self, case_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseReportDraftRow).where(CaseReportDraftRow.case_id == case_id)
                                    .order_by(CaseReportDraftRow.updated_at.desc()))).all()  # fmt: skip
        return [_draft(r) for r in rows]

    async def get(self, draft_id: str, case_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(CaseReportDraftRow, draft_id)
        return _draft(row) if row is not None and row.case_id == case_id else None

    async def create(self, *, workspace_id: str, case_id: str, title: str, template: str, blocks: list[Any],
                     by: str) -> dict[str, Any]:  # fmt: skip
        moment = datetime.now(UTC)
        async with self.db.session() as s, s.begin():
            count = len((await s.scalars(select(CaseReportDraftRow.id)
                                         .where(CaseReportDraftRow.case_id == case_id))).all())  # fmt: skip
            if count >= MAX_DRAFTS:
                raise DraftLimit(f"A case holds at most {MAX_DRAFTS} reports in the studio")
            row = CaseReportDraftRow(id=f"rd_{secrets.token_hex(8)}", workspace_id=workspace_id, case_id=case_id,
                                     title=title[:300], template=template, blocks=blocks, redactions=[], version=1,
                                     created_by=by[:128], created_at=moment, updated_by=by[:128], updated_at=moment)  # fmt: skip
            s.add(row)
            return _draft(row)

    async def save(self, draft_id: str, case_id: str, *, version: int, by: str,
                   changes: dict[str, Any]) -> dict[str, Any] | None:  # fmt: skip
        moment = datetime.now(UTC)
        values = {k: v for k, v in changes.items() if k in FIELDS}
        async with self.db.session() as s, s.begin():
            done = await s.execute(update(CaseReportDraftRow)
                                   .where(CaseReportDraftRow.id == draft_id, CaseReportDraftRow.case_id == case_id,
                                          CaseReportDraftRow.version == version)
                                   .values(**values, version=version + 1, updated_by=by[:128], updated_at=moment)
                                   .execution_options(synchronize_session=False))  # fmt: skip
            saved = getattr(done, "rowcount", 0) == 1
        current = await self.get(draft_id, case_id)
        if current is None:
            return None
        if not saved:
            raise StaleDraft(current)
        return current

    async def delete(self, draft_id: str, case_id: str) -> bool:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseReportDraftRow, draft_id)
            if row is None or row.case_id != case_id:
                return False
            await s.delete(row)
        return True
