"""Adding the scans from before the knowledge graph was turned on, and checking every scan is in it (1.209.0).

The backfill goes through every completed scan, oldest first. For each one it works out, from the scan alone, the
claims the graph should hold for it, adds any that are missing, and checks again. So the same job:

* **adds** the scans from before the graph was turned on;
* **repairs** a scan whose adding was interrupted;
* **checks** the rest: a scan that is complete is only read.

Since 1.211.0 it also looks for where each scan's claims disagree with what's known (see ``review``), so running it
once more after upgrading makes the review items for scans added before then.

The result counts the scans checked, the scans filled in, the claims added, and any scan still incomplete
afterwards (named, so it can be looked at). That is the count that has to come out clean on a copy of production
before the graph is relied on.

It is gentle on a busy server: one scan at a time, with a short pause between scans, and it stops where it has
got to when asked, to carry on from the start next time (complete scans are passed quickly).

``check_only`` counts what's missing without adding it, for checking a production graph without changing it.
The command line runs either (``argus --knowledge-backfill [--check-only]``), for a rehearsal on a copy of
production before the owner console's button is used on the real thing.
"""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import and_, func, or_, select

from argus.knowledge import review
from argus.knowledge.store import KnowledgeGraph
from argus.storage.db import Database, InvestigationRow, KnowledgeClaimRow
from argus.storage.repository import InvestigationRepository

BATCH = 50
PAUSE = 0.05  # seconds between scans: the backfill never crowds out the server's own work
MAX_NAMED = 20  # incomplete scans named in the result


def _scans() -> Any:
    return and_(InvestigationRow.status == "completed", InvestigationRow.node_count > 0)


async def status(db: Database) -> dict[str, int]:
    """Completed scans with findings, and how many of them are in the knowledge graph."""
    async with db.session() as s:
        scans = await s.scalar(select(func.count()).select_from(InvestigationRow).where(_scans()))
        added = await s.scalar(
            select(func.count(func.distinct(KnowledgeClaimRow.investigation_id)))
            .join(InvestigationRow, InvestigationRow.id == KnowledgeClaimRow.investigation_id)
            .where(_scans())
        )  # fmt: skip
    scans, added = int(scans or 0), int(added or 0)
    return {"scans": scans, "added": added, "left": max(0, scans - added)}


async def run(repo: InvestigationRepository, kg: KnowledgeGraph, stop: asyncio.Event | None = None,
              *, batch: int = BATCH, pause: float = PAUSE, check_only: bool = False) -> dict[str, Any]:  # fmt: skip
    """Check every completed scan against the graph and add what's missing (with ``check_only``, count it:
    ``claims_missing``). Stops early when ``stop`` is set (``finished`` is then false)."""
    stop = stop or asyncio.Event()
    done = {"checked": 0, "filled": 0, "claims_added": 0, "claims_missing": 0, "incomplete": 0}
    incomplete: list[str] = []
    after: tuple[Any, str] | None = None
    while not stop.is_set():
        stmt = (select(InvestigationRow.id, InvestigationRow.workspace_id, InvestigationRow.created_at)
                .where(_scans()).order_by(InvestigationRow.created_at, InvestigationRow.id).limit(batch))  # fmt: skip
        if after is not None:
            stmt = stmt.where(or_(InvestigationRow.created_at > after[0],
                                  and_(InvestigationRow.created_at == after[0], InvestigationRow.id > after[1])))  # fmt: skip
        async with repo.db.session() as s:
            rows = (await s.execute(stmt)).all()
        if not rows:
            break
        for row in rows:
            if stop.is_set():
                break
            after = (row.created_at, row.id)
            graph = await repo.load_graph(row.id)
            if graph is None:  # deleted meanwhile
                continue
            if check_only:
                found = await kg.check(row.workspace_id, row.id, graph)
                result = {"missing_before": 0, "added": 0, "missing": found["missing"]}
            else:
                result = await kg.reconcile(row.workspace_id, row.id, graph)
            done["checked"] += 1
            done["claims_missing"] += result["missing"]
            if result["missing_before"]:
                done["filled"] += 1
                done["claims_added"] += result["added"]
            if not check_only:  # where its claims disagree; known items are kept as they were
                await review.refresh_scan(kg, row.workspace_id, row.id)
            if result["missing"]:
                done["incomplete"] += 1
                if len(incomplete) < MAX_NAMED:
                    incomplete.append(row.id)
            if pause:
                await asyncio.sleep(pause)
    return {**done, "incomplete_scans": incomplete, "finished": not stop.is_set()}


async def health(db: Database, enabled: bool) -> dict[str, str] | None:
    """The owner console's Knowledge graph line: None while it is off, as by default."""
    if not enabled:
        return None
    found = await status(db)
    line = {"name": "Knowledge graph"}
    if found["left"]:
        return {**line, "status": "warn",
                "detail": f"{found['left']} of {found['scans']} completed scan(s) aren't in it yet",
                "fix": "Add them under Background work → Knowledge graph"}  # fmt: skip
    return {**line, "status": "ok", "detail": f"Every completed scan is in it ({found['scans']})"}
