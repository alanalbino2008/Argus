"""Where personal-data requests are kept (1.242.0). See :mod:`argus.privacy.requests`."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from argus.storage.db import Database, DataRequestRow

KINDS = ("access", "erasure")
STATUSES = ("open", "answered", "erased", "refused", "closed")
FINAL = ("answered", "erased", "refused", "closed")
DUE_DAYS = 30  # one month to answer (GDPR Article 12(3)); an extension is recorded in the note


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _stamp(value: datetime | None) -> str | None:
    aware = _aware(value)
    return aware.isoformat() if aware is not None else None


def _view(row: DataRequestRow, *, identifiers: bool = True) -> dict[str, Any]:
    due = _aware(row.due_at)
    out = {
        "id": row.id, "kind": row.kind, "label": row.label, "status": row.status,
        "received_at": _stamp(row.received_at),
        "due_at": due.isoformat() if due else None,
        "overdue": bool(due and row.status == "open" and due < _now()),
        "note": row.note or "", "outcome": row.outcome or {}, "created_by": row.created_by,
        "created_at": _stamp(row.created_at),
        "closed_by": row.closed_by, "closed_at": _stamp(row.closed_at),
    }  # fmt: skip
    if identifiers:
        out["identifiers"] = row.identifiers or {}
    return out


class DataRequests:
    def __init__(self, db: Database):
        self.db = db

    async def create(self, workspace_id: str, *, kind: str, label: str, identifiers: dict[str, list[str]],
                     received_at: datetime | None, note: str, by: str) -> dict[str, Any]:  # fmt: skip
        if kind not in KINDS:
            raise ValueError(f"A request is one of: {', '.join(KINDS)}")
        now = _now()
        received = _aware(received_at) or now
        if received > now + timedelta(minutes=5):
            raise ValueError("A request can't have been received in the future")
        row = DataRequestRow(id=f"dsr_{secrets.token_hex(10)}", workspace_id=workspace_id, kind=kind,
                             label=label.strip()[:300], identifiers=identifiers, status="open", received_at=received,
                             due_at=received + timedelta(days=DUE_DAYS), note=note.strip()[:2000], outcome={},
                             created_by=by, created_at=now, updated_at=now)  # fmt: skip
        async with self.db.session() as s, s.begin():
            s.add(row)
        return _view(row)

    async def list(self, workspace_id: str) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(DataRequestRow).where(DataRequestRow.workspace_id == workspace_id)
                                    .order_by(DataRequestRow.received_at.desc()))).all()  # fmt: skip
        out = [_view(r, identifiers=False) for r in rows]
        out.sort(key=lambda r: (r["status"] != "open", r["due_at"] or ""))  # what is due first
        return out

    async def get(self, workspace_id: str, request_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(DataRequestRow, request_id)
        return _view(row) if row is not None and row.workspace_id == workspace_id else None

    async def update(self, workspace_id: str, request_id: str, *, by: str, status: str | None = None,
                     note: str | None = None, outcome: dict[str, Any] | None = None) -> dict[str, Any] | None:  # fmt: skip
        if status is not None and status not in STATUSES:
            raise ValueError(f"Status must be one of: {', '.join(STATUSES)}")
        async with self.db.session() as s, s.begin():
            row = await s.get(DataRequestRow, request_id)
            if row is None or row.workspace_id != workspace_id:
                return None
            if status is not None and status != row.status:
                row.status = status
                row.closed_by, row.closed_at = (by, _now()) if status in FINAL else (None, None)
            if note is not None:
                row.note = note.strip()[:2000]
            if outcome is not None:
                row.outcome = {**(row.outcome or {}), **outcome}
            row.updated_at = _now()
            return _view(row)

    async def redact(self, workspace_id: str, request_id: str) -> None:
        """After an erasure, keep only how many of each identifier the request had: holding on to the details of
        someone whose data was just erased would undo it."""
        async with self.db.session() as s, s.begin():
            row = await s.get(DataRequestRow, request_id)
            if row is None or row.workspace_id != workspace_id:
                return
            held = row.identifiers or {}
            row.identifiers = {"redacted": True,
                               "counts": {k: len(v) for k, v in held.items() if isinstance(v, list) and v}}  # fmt: skip
            row.updated_at = _now()

    async def delete(self, workspace_id: str, request_id: str) -> bool:
        async with self.db.session() as s, s.begin():
            row = await s.get(DataRequestRow, request_id)
            if row is None or row.workspace_id != workspace_id:
                return False
            await s.delete(row)
            return True
