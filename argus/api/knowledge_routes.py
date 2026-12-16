"""The knowledge graph in the investigation view (1.210.0): where else this was found.

``GET /api/knowledge/sightings`` answers the details panel's "Seen in other scans" from the workspace knowledge
graph: matched however the value was written, with the sources and dates, and the cases each scan is in. Scans
in restricted cases the person can't open are left out (see :mod:`argus.knowledge.access`). While the graph is
off it says so, and the panel keeps v1's search.
"""

from __future__ import annotations

from datetime import UTC
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select

from argus.api.deps import WorkspaceContext, in_workspace
from argus.core.models import EntityType
from argus.knowledge import access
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
    found = [x for x in await request.app.state.knowledge.sightings(ws.id, type, value, hidden)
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
