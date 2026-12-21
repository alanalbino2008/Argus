"""A case and the workspace's threat-intelligence platforms, MISP and OpenCTI (1.247.0).

* ``GET  /api/investigation/{id}/intel``: the connections the case can use, and what they knew last time.
* ``POST /api/investigation/{id}/intel/lookup``: look the case's indicators up in every connection (or those named);
  matches are kept with the case and tag their entities ``misp`` / ``opencti``; MISP connections that report
  sightings get one per matched attribute, once per case.
* ``POST /api/investigation/{id}/intel/{channel id}/push``: send the case's indicators to MISP as one unpublished
  event (created the first time, added to afterwards).

Looking up and sending need an analyst; both are audited. Connections are managed with the other integrations
(``/api/notifications/channels``, types ``misp`` and ``opencti``).
"""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from argus.api.deps import WorkspaceContext, audit, in_workspace
from argus.core.graph import IntelligenceGraph
from argus.notify import threat_platforms as tp
from argus.notify.transport import Transport
from argus.security.auth import Role
from argus.storage.annotation_repo import AnnotationLimit

router = APIRouter(prefix="/api/investigation", tags=["threat intelligence"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))


class LookupRequest(BaseModel):
    channel_ids: list[str] | None = Field(default=None, max_length=20,
                                          description="Only these connections (default: every MISP and OpenCTI one)")  # fmt: skip


def _transport(request: Request) -> Transport:
    return getattr(request.app.state, "intel_transport", None) or Transport(request.app.state.settings)


async def _case(request: Request, inv_id: str, ws: WorkspaceContext) -> tuple[Any, IntelligenceGraph]:
    repo = request.app.state.repo
    inv = await repo.get_investigation(inv_id)
    if inv is None or inv.workspace_id != ws.id:
        raise HTTPException(status_code=404, detail="Investigation not found")
    graph = await repo.load_graph(inv_id, shared=True)  # read-only
    if graph is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return inv, graph


def _connection(channel: dict[str, Any]) -> dict[str, Any]:
    return {"id": channel["id"], "name": channel["name"], "type": channel["type"], "host": channel.get("host"),
            "can_send": channel["type"] == "misp", "report_sightings": bool(channel.get("report_sightings")),
            "sharing": channel.get("sharing")}  # fmt: skip


@router.get("/{inv_id}/intel")
async def intel(inv_id: str, request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """The MISP and OpenCTI connections this case can use, and what they knew at the last lookup."""
    await _case(request, inv_id, ws)
    connections = await request.app.state.notifications.intel_connections(workspace_id=ws.id)
    return {"connections": [_connection(c) for c, _ in connections],
            "matches": await request.app.state.intel_matches.list(workspace_id=ws.id, investigation_id=inv_id)}  # fmt: skip


async def _tag(request: Request, ws: WorkspaceContext, item: tp.Indicator, tag: str, by: str) -> None:
    annotations = request.app.state.annotations
    current = await annotations.get(ws.id, item.entity_id) or {}
    tags = list(current.get("tags") or [])
    if any(t.lower() == tag for t in tags):
        return
    with contextlib.suppress(AnnotationLimit):  # at the workspace's limit the match is still kept with the case
        await annotations.put(ws.id, item.entity_id, entity_type=item.entity_type,
                              value=current.get("value") or item.value, tags=[*tags, tag],
                              note=current.get("note") or "", by=by)  # fmt: skip


@router.post("/{inv_id}/intel/lookup")
async def lookup(inv_id: str, request: Request, body: LookupRequest | None = None,
                 ws: WorkspaceContext = ANALYST) -> dict[str, Any]:  # fmt: skip
    """Look the case's indicators up in the workspace's MISP and OpenCTI connections."""
    inv, graph = await _case(request, inv_id, ws)
    connections = await request.app.state.notifications.intel_connections(workspace_id=ws.id)
    if body and body.channel_ids is not None:
        connections = [(c, s) for c, s in connections if c["id"] in set(body.channel_ids)]
    if not connections:
        raise HTTPException(status_code=409, detail="Connect MISP or OpenCTI first (Monitoring → Notifications)")
    items = tp.indicators(graph)
    by_key = {i.value.lower(): i for i in items}
    store = request.app.state.intel_matches
    transport, own = _transport(request), getattr(request.app.state, "intel_transport", None) is None
    results: list[dict[str, Any]] = []
    try:
        for channel, secrets in connections:
            kind, label = channel["type"], tp.LABELS[channel["type"]]
            outcome: dict[str, Any] = {"channel_id": channel["id"], "name": channel["name"], "type": kind,
                                       "checked": len(items), "matched": 0, "sighted": 0}  # fmt: skip
            found = await tp.LOOKUPS[kind](transport, secrets, items) if items else tp.Lookup()
            if found.error:
                results.append({**outcome, "ok": False, "error": found.error})
                continue  # what it knew last time stays as it was
            now = datetime.now(UTC)
            matched = [(by_key[k], hits) for k, hits in found.hits.items() if k in by_key and hits]
            rows: list[dict[str, Any]] = [{"entity_id": i.entity_id, "entity_type": i.entity_type, "value": i.value,
                                           "hits": [h.to_dict() for h in hits]} for i, hits in matched]  # fmt: skip
            kept = await store.record(workspace_id=ws.id, investigation_id=inv_id, channel_id=channel["id"],
                                      found=rows, now=now)  # fmt: skip
            by = f"{label}: {channel['name']}"
            for item, _hits in matched:
                await _tag(request, ws, item, kind, by)
            if kind == "misp" and secrets.get("report_sightings"):
                for match in kept:
                    refs = [h["ref"] for h in match["hits"] if h.get("ref")]
                    if match["sighted_at"] or not refs or not await store.mark_sighted(match["id"], now):
                        continue
                    reported = [await tp.misp_sighting(transport, secrets, ref, now) for ref in refs]
                    if all(r.ok for r in reported):
                        outcome["sighted"] += 1
                    else:
                        await store.unmark_sighted(match["id"])
            results.append({**outcome, "ok": True, "matched": len(kept)})
    finally:
        if own:
            await transport.close()
    await audit(request, ws.principal, "investigation.intel_lookup", inv_id, details={
        "indicators": len(items), "target": inv.config.target,
        "connections": [{k: r[k] for k in ("channel_id", "type", "ok", "matched", "sighted")} for r in results],
    })  # fmt: skip
    return {"checked": len(items), "results": results,
            "matches": await store.list(workspace_id=ws.id, investigation_id=inv_id)}  # fmt: skip


@router.post("/{inv_id}/intel/{channel_id}/push")
async def push(inv_id: str, channel_id: str, request: Request, ws: WorkspaceContext = ANALYST) -> dict[str, Any]:
    """Send the case's indicators to MISP as one unpublished event (TLP:AMBER); sending again adds what's new."""
    inv, graph = await _case(request, inv_id, ws)
    connections = await request.app.state.notifications.intel_connections(workspace_id=ws.id)
    found = next(((c, s) for c, s in connections if c["id"] == channel_id), None)
    if found is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    channel, secrets = found
    if channel["type"] != "misp":
        raise HTTPException(status_code=422, detail="Cases are sent to OpenCTI through the TAXII feed")
    items = tp.indicators(graph)
    if not items:
        raise HTTPException(status_code=422, detail="This case has no indicators MISP can hold")
    started = inv.created_at if isinstance(getattr(inv, "created_at", None), datetime) else datetime.now(UTC)
    event_uuid = tp.misp_event_uuid(ws.id, inv_id, channel_id)
    transport, own = _transport(request), getattr(request.app.state, "intel_transport", None) is None
    try:
        result = await tp.misp_push(transport, secrets, event_uuid=event_uuid, info=f"Argus: {inv.config.target}",
                                    date=started.date().isoformat(), items=items)  # fmt: skip
    finally:
        if own:
            await transport.close()
    await audit(request, ws.principal, "investigation.export", inv_id, outcome="success" if result.ok else "failure",
                details={"format": "misp", "channel_id": channel_id, "event_uuid": event_uuid,
                         "indicators": len(items), "result": result.reference or result.error})  # fmt: skip
    if not result.ok:
        raise HTTPException(status_code=502, detail=result.error or "MISP refused the event")
    return {"ok": True, "event_uuid": event_uuid, "reference": result.reference, "indicators": len(items)}
