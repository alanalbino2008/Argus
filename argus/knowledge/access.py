"""Need-to-know in the knowledge graph (1.210.0): what one person may see of it.

The graph is one per workspace, so a finding in one case shows up when the same email or domain turns up in
another. That must not undo restricted cases: a case only its owner and members can open stays invisible to
everyone else, including what its scans found.

So, for each person, the scans that are in a restricted case they can't open are **hidden**. Their claims are
left out of every answer, and an entity that only they found is "not found", exactly like one that doesn't
exist. A scan in a restricted case is hidden even if it's also in an open case: being in one restricted case is
enough to make it need-to-know.

Which scans are in which cases comes from ``case_scans`` (plain ids). It is filled from the cases' scan items the
first time each server needs it (their details may be encrypted, which a migration can't read), and kept in step
after that. Until it is filled nothing is answered, so a scan can't slip through.
"""

from __future__ import annotations

import asyncio
import weakref
from typing import Any

from sqlalchemy import select

from argus.storage.case_repo import visible
from argus.storage.db import CaseItemRow, CaseRow, CaseScanRow, Database

_filled: weakref.WeakSet[Database] = weakref.WeakSet()
_locks: weakref.WeakKeyDictionary[Database, asyncio.Lock] = weakref.WeakKeyDictionary()


async def ensure_filled(db: Database) -> None:
    """Fill ``case_scans`` from every case's scan items, once per server (idempotent: only missing rows are added)."""
    if db in _filled:
        return
    async with _locks.setdefault(db, asyncio.Lock()):
        if db in _filled:
            return
        async with db.session() as s, s.begin():
            known = set((await s.scalars(select(CaseScanRow.item_id))).all())
            rows = (await s.execute(select(CaseItemRow, CaseRow.workspace_id)
                                    .join(CaseRow, CaseRow.id == CaseItemRow.case_id)
                                    .where(CaseItemRow.kind == "scan"))).all()  # fmt: skip
            for item, workspace_id in rows:
                scan = str((item.data or {}).get("investigation_id") or "")
                if scan and item.id not in known:
                    s.add(CaseScanRow(item_id=item.id, case_id=item.case_id, workspace_id=workspace_id,
                                      investigation_id=scan[:32]))  # fmt: skip
        _filled.add(db)


def forget(db: Database) -> None:
    """Fill again next time (tests, and a restore that replaced the database)."""
    _filled.discard(db)


async def hidden_scans(db: Database, workspace_id: str, who: str) -> set[str]:
    """The scans this person may not see: those in a restricted case they can't open."""
    await ensure_filled(db)
    async with db.session() as s:
        rows = (await s.execute(
            select(CaseScanRow.investigation_id, CaseRow.created_by, CaseRow.members, CaseRow.restricted)
            .join(CaseRow, CaseRow.id == CaseScanRow.case_id)
            .where(CaseScanRow.workspace_id == workspace_id, CaseRow.restricted.is_(True)))).all()  # fmt: skip
    return {r.investigation_id for r in rows
            if not visible({"restricted": r.restricted, "created_by": r.created_by, "members": r.members}, who)}  # fmt: skip


async def restricted_scans(db: Database, workspace_id: str) -> set[str]:
    """Every scan in a restricted case of the workspace (1.222.0): what background work, which acts for no one
    person, leaves out."""
    await ensure_filled(db)
    async with db.session() as s:
        rows = await s.scalars(select(CaseScanRow.investigation_id)
                               .join(CaseRow, CaseRow.id == CaseScanRow.case_id)
                               .where(CaseScanRow.workspace_id == workspace_id, CaseRow.restricted.is_(True)))  # fmt: skip
        return set(rows.all())


async def cases_of(db: Database, workspace_id: str, who: str, scans: set[str]) -> dict[str, list[dict[str, Any]]]:
    """For each scan, the cases it's in that this person can open: ``{scan: [{id, title, restricted}]}``."""
    if not scans:
        return {}
    await ensure_filled(db)
    out: dict[str, list[dict[str, Any]]] = {}
    async with db.session() as s:
        rows = (await s.execute(select(CaseScanRow.investigation_id, CaseRow)
                                .join(CaseRow, CaseRow.id == CaseScanRow.case_id)
                                .where(CaseScanRow.workspace_id == workspace_id,
                                       CaseScanRow.investigation_id.in_(sorted(scans)))
                                .order_by(CaseRow.created_at))).all()  # fmt: skip
    for scan, case in rows:
        if visible(case, who) and all(c["id"] != case.id for c in out.get(scan, [])):
            out.setdefault(scan, []).append({"id": case.id, "title": case.title, "restricted": bool(case.restricted)})
    return out
