"""The knowledge graph in the investigation view (1.210.0): where else this was found.

``GET /api/knowledge/sightings`` answers the details panel's "Seen in other scans" from the workspace knowledge
graph: matched however the value was written, with the sources and dates, and the cases each scan is in. Scans
in restricted cases the person can't open are left out (see :mod:`argus.knowledge.access`). While the graph is
off it says so, and the panel keeps v1's search.

``GET /api/knowledge/entity`` (1.211.0) gives the panel the rest: the entity in the graph, the people or
organisations that may be the same (with the evidence), the decisions made about it, and where its sources
disagree. Merging and the rest are done through API v2.
"""

from __future__ import annotations

from datetime import UTC
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select

from argus.api.deps import WorkspaceContext, in_workspace
from argus.core.models import EntityType
from argus.knowledge import access, matching, review
from argus.security.auth import Role
from argus.storage.db import InvestigationRow

router = APIRouter(prefix="/api/knowledge", tags=["knowledge graph"])
VIEWER = Depends(in_workspace(Role.VIEWER))
TYPES = "^(" + "|".join(t.value for t in EntityType) + ")$"
SHOWN = 20


@router.get("/sightings")
async def sightings(request: Request, ws: WorkspaceContext = VIEWER,
                    type: str = Query(..., pattern=TYPES),
                    value: str = Query(..., min_length=1, max_length=2048),
                    investigation_id: str | None = Query(None, max_length=32,
                                                         description="The scan being looked at: left out")
                    ) -> dict[str, Any]:  # fmt: skip
    """The other scans this value was found in, most recent first (up to 20, with the total)."""
    if not request.app.state.settings.knowledge_graph:
        return {"enabled": False, "scans": [], "total": 0}
    db = request.app.state.db
    who = ws.principal.name
    hidden = await access.hidden_scans(db, ws.id, who)
    found = [x for x in await request.app.state.knowledge.sightings(ws.id, type, value, hidden,
                                                                    current=investigation_id)
             if x["investigation_id"] != investigation_id]  # fmt: skip
    shown = found[:SHOWN]
    ids = {x["investigation_id"] for x in shown}
    cases = await access.cases_of(db, ws.id, who, ids)
    async with db.session() as s:
        rows = {r.id: r for r in (await s.execute(
            select(InvestigationRow.id, InvestigationRow.target, InvestigationRow.created_at)
            .where(InvestigationRow.workspace_id == ws.id, InvestigationRow.id.in_(sorted(ids))))).all()}  # fmt: skip
    scans = [{**x, "target": rows[x["investigation_id"]].target,
              "created_at": _aware(rows[x["investigation_id"]].created_at),
              "cases": cases.get(x["investigation_id"], [])} for x in shown if x["investigation_id"] in rows]  # fmt: skip
    return {"enabled": True, "scans": scans, "total": len(found)}


def _aware(value: Any) -> str | None:
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat() if value else None


@router.get("/entity")
async def knowledge_entity(request: Request, ws: WorkspaceContext = VIEWER,
                           type: str = Query(..., pattern=TYPES),
                           value: str = Query(..., min_length=1, max_length=2048),
                           investigation_id: str = Query(..., max_length=32)) -> dict[str, Any]:  # fmt: skip
    """This scan's entity in the knowledge graph, with its suggested matches, decisions and review items."""
    if not request.app.state.settings.knowledge_graph:
        return {"enabled": False}
    kg, db = request.app.state.knowledge, request.app.state.db
    hidden = await access.hidden_scans(db, ws.id, ws.principal.name)
    root = await kg.entity_in(ws.id, type, value, investigation_id)
    found = await kg.summaries(ws.id, hidden, entity_id=root, limit=1) if root else []
    if not found:
        return {"enabled": True, "entity": None}
    await review.refresh(kg, ws.id, root)
    history = []
    for record in await matching.history(kg, ws.id, root):
        ends = [
            await kg.summaries(ws.id, hidden, entity_id=x, limit=1) for x in (record["entity_id"], record["into_id"])
        ]
        if all(ends):  # a decision about something the reader can't see isn't shown
            history.append({**record, "entity": ends[0][0]["label"], "into": ends[1][0]["label"]})
    return {"enabled": True,
            "entity": {k: v for k, v in found[0].items() if not k.startswith("_")},
            "matches": await matching.suggestions(kg, ws.id, root, hidden),
            "merges": history,
            "reviews": [{k: v for k, v in r.items() if not k.startswith("_")}
                        for r in await review.items(kg, ws.id, hidden, entity_id=root)]}  # fmt: skip
