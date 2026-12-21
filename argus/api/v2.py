"""API v2 (stable from 2.0.0; previewed from 1.207.0): the conventions Argus 2.0's API is built on.

v1 (``/api/...``) stays as it is. v2 lives under ``/api/v2`` and differs in three ways, the same for every
resource added to it from now on:

* **Lists are pages with a cursor.** ``{"data": [...], "next_cursor": "..."}``; pass ``cursor`` to get the next
  page, until ``next_cursor`` is null. Pages are cut on a stable order (creation time, then id), so items added
  meanwhile never shift a page or appear twice, as they could with v1's ``offset``.
* **Errors are problem details** (RFC 9457, ``application/problem+json``): ``type``, ``title``, ``status``,
  ``detail`` and ``instance``, plus ``errors`` for invalid input.
* **Every response says its version** in ``Argus-API-Version: 2``.

Authentication, workspaces, roles and need-to-know (restricted cases) are v1's, unchanged.

**Entities and claims** (1.210.0) read the workspace knowledge graph, with need-to-know: what was found only in
scans of restricted cases the caller can't open is left out, and an entity only they found is "not found".
**Matching** (1.211.0): suggested matches, merges an analyst can undo, "not the same", and review items where
sources disagree.
"""

from __future__ import annotations

import base64
import binascii
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import and_, func, or_, select
from starlette.exceptions import HTTPException as StarletteHTTPException

from argus.api.deps import WorkspaceContext, audit, in_workspace
from argus.collect import local
from argus.core.models import EntityType
from argus.intel import gazetteer
from argus.intel.query import QueryError
from argus.knowledge import access, aql, changes, matching, review
from argus.security import vault
from argus.security.auth import Role
from argus.storage.db import CaseRow, InvestigationRow

PREFIX = "/api/v2"
VERSION = "2"
PROBLEM = "application/problem+json"


def _versioned(response: Response) -> None:
    response.headers["Argus-API-Version"] = VERSION


router = APIRouter(prefix=PREFIX, tags=["v2"], dependencies=[Depends(_versioned)])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))
ADMIN = Depends(in_workspace(Role.ADMIN))


# ---------------------------------------------------------------------------- cursors
def encode_cursor(at: datetime, item_id: str) -> str:
    raw = json.dumps({"t": at.isoformat(), "i": item_id}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    """(time, id) of the last item of the previous page. A cursor is opaque to callers: one that wasn't given by
    Argus is refused (400), never guessed at."""
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        return datetime.fromisoformat(data["t"]), str(data["i"])
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise HTTPException(400, "The cursor isn't one Argus gave: start again without it") from exc


def _after(column: Any, id_column: Any, cursor: str | None) -> Any:
    """Newest first: items strictly after the cursor's (time, id)."""
    if not cursor:
        return None
    at, item_id = decode_cursor(cursor)
    return or_(column < at, and_(column == at, id_column < item_id))


def page(items: list[dict[str, Any]], limit: int, last: tuple[datetime, str] | None) -> dict[str, Any]:
    return {"data": items[:limit], "next_cursor": encode_cursor(*last) if last and len(items) > limit else None}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


# ---------------------------------------------------------------------------- resources
@router.get("")
async def index() -> dict[str, Any]:
    """What v2 offers. v2 is stable from Argus 2.0.0: it changes only by adding, and anything removed is
    deprecated first, with a Sunset date."""
    return {"version": 2, "status": "stable", "resources": {"cases": f"{PREFIX}/cases",
            "investigations": f"{PREFIX}/investigations", "entities": f"{PREFIX}/entities",
            "reviews": f"{PREFIX}/reviews", "query": f"{PREFIX}/query",
            "changes": f"{PREFIX}/changes", "dns": f"{PREFIX}/dns",
            "index": f"{PREFIX}/index", "registers": f"{PREFIX}/registers",
            "places": f"{PREFIX}/places", "names": f"{PREFIX}/names",
            "costs": f"{PREFIX}/costs", "scoring": f"{PREFIX}/scoring/quality"},
            "docs": "/api/docs"}  # fmt: skip


@router.get("/investigations")
async def investigations(request: Request, ws: WorkspaceContext = VIEWER, limit: int = Query(50, ge=1, le=200),
                         cursor: str | None = Query(None, max_length=400),
                         status: str | None = Query(None, pattern="^[a-z]{1,16}$"),
                         target: str | None = Query(None, min_length=1, max_length=253)) -> dict[str, Any]:  # fmt: skip
    """Scans, newest first. ``target`` keeps those whose target contains it (any case); running scans show their
    live status and counts (2.1.0)."""
    from argus.api import server  # the engines running in this process; server installs this router

    row = InvestigationRow
    want = target.lower() if target else None
    after_decrypting = bool(want) and vault.values_encrypted()  # encrypted targets: matched after reading them
    found: list[InvestigationRow] = []
    after = cursor
    async with request.app.state.db.session() as s:
        while len(found) <= limit:
            stmt = (select(row).where(row.workspace_id == ws.id)
                    .order_by(row.created_at.desc(), row.id.desc()).limit(limit + 1))  # fmt: skip
            if (where := _after(row.created_at, row.id, after)) is not None:
                stmt = stmt.where(where)
            if status:
                stmt = stmt.where(row.status == status)
            if want and not after_decrypting:
                stmt = stmt.where(func.lower(row.target).contains(want, autoescape=True))
            batch = (await s.scalars(stmt)).all()
            found += [r for r in batch if not after_decrypting or want in (r.target or "").lower()]
            if len(batch) <= limit or not after_decrypting:
                break
            after = encode_cursor(batch[-1].created_at, batch[-1].id)
    items = []
    for r in found:
        item = {"id": r.id, "name": (r.data or {}).get("name"), "target": r.target, "target_type": r.target_type,
                "status": r.status, "created_at": _iso(r.created_at), "completed_at": _iso(r.completed_at),
                "entities": r.node_count, "links": r.edge_count,
                "threat_exposure_score": ((r.data or {}).get("analytics") or {}).get("threat_exposure_score")}  # fmt: skip
        if engine := server.INVESTIGATIONS.get(r.id):  # running here: its live numbers
            item.update(status=engine.investigation.status.value, entities=engine.graph.node_count,
                        links=engine.graph.edge_count)  # fmt: skip
        items.append(item)
    last = (found[limit - 1].created_at, found[limit - 1].id) if len(found) > limit else None
    return page(items, limit, last)


@router.get("/cases")
async def cases(request: Request, ws: WorkspaceContext = VIEWER, limit: int = Query(50, ge=1, le=200),
                cursor: str | None = Query(None, max_length=400)) -> dict[str, Any]:  # fmt: skip
    """Cases this person may see, newest first: restricted cases they aren't on are left out unless they hold a
    break-glass grant on them now, as in v1. Each says how the caller reaches it (``access``) and what it holds."""
    repo = request.app.state.cases
    rows: dict[str, CaseRow] = {}
    found: list[dict[str, Any]] = []
    after = cursor
    while len(found) <= limit:  # restricted cases are filtered after reading: read until the page is full
        stmt = (select(CaseRow).where(CaseRow.workspace_id == ws.id)
                .order_by(CaseRow.created_at.desc(), CaseRow.id.desc()).limit(limit + 1))  # fmt: skip
        if (where := _after(CaseRow.created_at, CaseRow.id, after)) is not None:
            stmt = stmt.where(where)
        async with request.app.state.db.session() as s:
            batch = (await s.scalars(stmt)).all()
        rows.update((r.id, r) for r in batch)
        found += await repo.as_seen_by(batch, workspace_id=ws.id, who=ws.principal.name)
        if len(batch) <= limit:
            break
        after = encode_cursor(batch[-1].created_at, batch[-1].id)
    months = request.app.state.settings.case_review_months
    cutoff = (datetime.now(UTC) - timedelta(days=months * 30)).isoformat() if months else None
    items = []
    for c in found:
        item = {k: c[k] for k in ("id", "title", "purpose", "status", "restricted", "tags", "access", "counts",
                                  "created_by", "created_at", "updated_at")}  # fmt: skip
        if c.get("break_glass"):
            item["break_glass"] = c["break_glass"]
        if cutoff:  # untouched for months, a case is due for review (as in v1)
            item["review_due"] = bool(c.get("updated_at") and c["updated_at"] < cutoff)
        items.append(item)
    last = None
    if len(found) > limit:
        at = rows[found[limit - 1]["id"]]
        last = (at.created_at, at.id)
    return page(items, limit, last)


# ---------------------------------------------------------------------------- the knowledge graph (1.210.0)
TYPES = "^(" + "|".join(t.value for t in EntityType) + ")$"


def _graph_on(request: Request) -> Any:
    if not request.app.state.settings.knowledge_graph:
        raise HTTPException(404, "The knowledge graph isn't turned on here (ARGUS_KNOWLEDGE_GRAPH)")
    return request.app.state.knowledge


async def _hidden(request: Request, ws: WorkspaceContext) -> set[str]:
    return await access.hidden_scans(request.app.state.db, ws.id, ws.principal.name)


def _public(item: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in item.items() if not k.startswith("_")}


async def _scans(request: Request, ws: WorkspaceContext, ids: set[str]) -> dict[str, dict[str, Any]]:
    """Each scan's target and date, with the cases it's in that the caller can open."""
    if not ids:
        return {}
    cases = await access.cases_of(request.app.state.db, ws.id, ws.principal.name, ids)
    async with request.app.state.db.session() as s:
        rows = (await s.execute(select(InvestigationRow.id, InvestigationRow.target, InvestigationRow.created_at)
                                .where(InvestigationRow.workspace_id == ws.id,
                                       InvestigationRow.id.in_(sorted(ids))))).all()  # fmt: skip
    return {r.id: {"id": r.id, "target": r.target, "created_at": _iso(r.created_at), "cases": cases.get(r.id, [])}
            for r in rows}  # fmt: skip


@router.get("/entities")
async def entities(request: Request, ws: WorkspaceContext = VIEWER,
                   type: str | None = Query(None, pattern=TYPES, description="An entity type, such as email"),
                   value: str | None = Query(None, min_length=1, max_length=2048,
                                             description="Find this value (with type), in any spelling"),
                   limit: int = Query(50, ge=1, le=200),
                   cursor: str | None = Query(None, max_length=400)) -> dict[str, Any]:  # fmt: skip
    """Entities in the workspace's knowledge graph, most recently seen first. With ``type`` and ``value``, the
    entities with that value, however it was written (``ALICE@Example.com`` finds ``alice@example.com``): one for
    an identifier, one per scan for a name."""
    kg = _graph_on(request)
    lookup = None
    if value is not None:
        if type is None:
            raise HTTPException(422, "Give the type with the value, such as type=email")
        lookup = await kg.lookup_key(ws.id, type, value)
        if lookup is None:
            return page([], limit, None)
    rows = await kg.summaries(ws.id, await _hidden(request, ws), entity_type=type, lookup=lookup, limit=limit + 1,
                              after=decode_cursor(cursor) if cursor else None)  # fmt: skip
    last = (rows[limit - 1]["_last"], rows[limit - 1]["id"]) if len(rows) > limit else None
    return page([_public(r) for r in rows], limit, last)


@router.get("/entities/{entity_id}")
async def entity(request: Request, entity_id: str, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """One entity: what the caller may see of it, with the scans and cases it was found in."""
    kg = _graph_on(request)
    hidden = await _hidden(request, ws)
    found = await kg.summaries(ws.id, hidden, entity_id=entity_id[:32], limit=1)
    if not found:
        raise HTTPException(404, "No such entity")
    sightings = await kg.sightings_of(ws.id, entity_id[:32], hidden)
    scans = await _scans(request, ws, {x["investigation_id"] for x in sightings})
    cases: dict[str, dict[str, Any]] = {}
    for scan in scans.values():
        for case in scan["cases"]:
            cases.setdefault(case["id"], case)
    root = found[0]["id"]
    await review.refresh(kg, ws.id, root)
    return {**_public(found[0]), "found_in": [{**scans[x["investigation_id"]], "sources": x["sources"],
            "first": x["first"], "last": x["last"], "same": x["same"]} for x in sightings
            if x["investigation_id"] in scans], "cases": list(cases.values()),
            "merges": await _history(kg, ws, root, hidden),
            "reviews": [_public(r) for r in await review.items(kg, ws.id, hidden, entity_id=root)]}  # fmt: skip


async def _history(kg: Any, ws: WorkspaceContext, root: str, hidden: set[str]) -> list[dict[str, Any]]:
    """The decisions about a group, naming only what the caller may see."""
    out = []
    for record in await matching.history(kg, ws.id, root):
        ends = [
            await kg.summaries(ws.id, hidden, entity_id=x, limit=1) for x in (record["entity_id"], record["into_id"])
        ]
        if all(ends):  # a decision about something the caller can't see isn't shown
            out.append({**record, "entity": _label(ends[0]), "into": _label(ends[1])})
    return out


def _label(found: list[dict[str, Any]]) -> dict[str, Any] | None:
    return {"id": found[0]["id"], "label": found[0]["label"]} if found else None


@router.get("/entities/{entity_id}/matches")
async def matches(request: Request, entity_id: str, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """People or organisations that may be the same as this one, best first, each with the evidence. The same name
    alone is never enough. ``data`` is empty for other kinds of entity."""
    kg = _graph_on(request)
    hidden = await _hidden(request, ws)
    if not await kg.summaries(ws.id, hidden, entity_id=entity_id[:32], limit=1):
        raise HTTPException(404, "No such entity")
    return {"data": await matching.suggestions(kg, ws.id, entity_id[:32], hidden), "next_cursor": None}


@router.post("/entities/{entity_id}/merge", status_code=201)
async def merge(request: Request, entity_id: str, ws: WorkspaceContext = ANALYST,
                into: str = Body(..., embed=True, max_length=32),
                reason: str = Body("", embed=True, max_length=500)) -> dict[str, Any]:  # fmt: skip
    """Merge this entity (and anything merged into it) into ``into``: from now on they're read as one. Recorded,
    audited, and undone with ``POST /api/v2/merges/{id}/undo``."""
    kg = _graph_on(request)
    try:
        done = await matching.merge(kg, ws.id, entity_id[:32], into, by=ws.principal.name,
                                    hidden=await _hidden(request, ws), reason=reason)  # fmt: skip
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except matching.MatchError as exc:
        raise HTTPException(409, str(exc)) from exc
    await review.refresh(kg, ws.id, done["into_id"])
    await audit(request, ws.principal, "knowledge.merge", done["id"],
                details={"entity": done["entity_id"], "into": done["into_id"], "evidence": done["evidence"]})  # fmt: skip
    return done


@router.post("/entities/{entity_id}/distinct", status_code=201)
async def not_the_same(request: Request, entity_id: str, ws: WorkspaceContext = ANALYST,
                       other: str = Body(..., embed=True, max_length=32),
                       reason: str = Body("", embed=True, max_length=500)) -> dict[str, Any]:  # fmt: skip
    """Record that this entity and ``other`` aren't the same, so they're no longer suggested."""
    kg = _graph_on(request)
    try:
        done = await matching.distinct(kg, ws.id, entity_id[:32], other, by=ws.principal.name,
                                       hidden=await _hidden(request, ws), reason=reason)  # fmt: skip
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except matching.MatchError as exc:
        raise HTTPException(409, str(exc)) from exc
    await audit(request, ws.principal, "knowledge.distinct", done["id"],
                details={"entity": done["entity_id"], "other": done["into_id"]})  # fmt: skip
    return done


@router.post("/merges/{merge_id}/undo")
async def undo_merge(request: Request, merge_id: str, ws: WorkspaceContext = ANALYST) -> dict[str, Any]:
    """Undo a merge: what it merged is read on its own again. The record stays, marked as undone."""
    kg = _graph_on(request)
    try:
        done = await matching.undo(kg, ws.id, merge_id[:32], by=ws.principal.name)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except matching.MatchError as exc:
        raise HTTPException(409, str(exc)) from exc
    for root in {await kg.root(ws.id, done["entity_id"]), await kg.root(ws.id, done["into_id"])} - {None}:
        await review.refresh(kg, ws.id, root)
    await audit(request, ws.principal, "knowledge.merge_undo", done["id"],
                details={"entity": done["entity_id"], "into": done["into_id"]})  # fmt: skip
    return done


@router.get("/reviews")
async def reviews(request: Request, ws: WorkspaceContext = VIEWER, limit: int = Query(50, ge=1, le=200),
                  cursor: str | None = Query(None, max_length=400),
                  status: str = Query("open", pattern="^(open|resolved|dismissed|all)$")) -> dict[str, Any]:  # fmt: skip
    """Where sources disagree, newest first: different dates for the same link, or different values for a fact
    there is only one of. Only items whose every claim the caller may see."""
    kg = _graph_on(request)
    rows = await review.items(kg, ws.id, await _hidden(request, ws), status=None if status == "all" else status,
                              limit=limit + 1, after=decode_cursor(cursor) if cursor else None)  # fmt: skip
    last = (rows[limit - 1]["_at"], rows[limit - 1]["id"]) if len(rows) > limit else None
    return page([_public(r) for r in rows], limit, last)


@router.post("/reviews/{review_id}")
async def decide_review(request: Request, review_id: str, ws: WorkspaceContext = ANALYST,
                        status: str = Body(..., embed=True, pattern="^(open|resolved|dismissed)$"),
                        note: str = Body("", embed=True, max_length=500)) -> dict[str, Any]:  # fmt: skip
    """Resolve a review item (say which is right in ``note``), dismiss it, or open it again."""
    kg = _graph_on(request)
    if await review.get(kg, ws.id, review_id[:32], await _hidden(request, ws)) is None:
        raise HTTPException(404, "No such review item")
    done = await review.decide(kg, review_id[:32], status=status, note=note, by=ws.principal.name)
    await audit(request, ws.principal, "knowledge.review", review_id[:32], details={"status": status})
    return _public(done)


@router.get("/query")
async def graph_query_help(request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """AQL over the knowledge graph: the syntax, with ``AT``, ``DURING`` and ``GRADE``, and examples."""
    _graph_on(request)
    return {"syntax": aql.syntax(), "examples": aql.EXAMPLES}


@router.post("/query")
async def query(request: Request, ws: WorkspaceContext = VIEWER,
                text: str = Body(..., embed=True, alias="query", min_length=1, max_length=2000)) -> dict[str, Any]:  # fmt: skip
    """Run an AQL query across every scan in the workspace, as the caller may see it. ``complete`` is false, with
    ``incomplete_because``, when the query reached a limit on how much it reads."""
    kg = _graph_on(request)
    try:
        result = await aql.run(kg, ws.id, await _hidden(request, ws), text)
    except QueryError as exc:
        where = f" (at character {exc.position})" if exc.position is not None else ""
        raise HTTPException(400, f"{exc}{where}") from exc
    await audit(request, ws.principal, "knowledge.query", None,
                details={"count": result["count"], "scope": result["scope"], "complete": result["complete"]})  # fmt: skip
    return result


INCLUDE = "^(all|(new|again|ended)(,(new|again|ended))*)$"


@router.get("/changes")
async def change_feed(request: Request, ws: WorkspaceContext = VIEWER, limit: int = Query(50, ge=1, le=200),
                      cursor: str | None = Query(None, max_length=400),
                      since: str | None = Query(None, max_length=40, description="An ISO time, or now"),
                      type: str | None = Query(None, pattern=TYPES),
                      include: str = Query("new,ended", pattern=INCLUDE)) -> dict[str, Any]:  # fmt: skip
    """What the knowledge graph learned, oldest first: each claim as ``new`` (first known), ``again`` (said again)
    or ``ended`` (a link said to have ended). Keep ``next_cursor`` and ask again with it for what changed since;
    ``since=now`` starts from now. By default ``again`` is left out."""
    return await _feed(request, ws, None, limit=limit, cursor=cursor, since=since, entity_type=type, include=include)


@router.get("/entities/{entity_id}/changes")
async def entity_changes(request: Request, entity_id: str, ws: WorkspaceContext = VIEWER,
                         limit: int = Query(50, ge=1, le=200), cursor: str | None = Query(None, max_length=400),
                         since: str | None = Query(None, max_length=40, description="An ISO time, or now"),
                         include: str = Query("new,ended", pattern=INCLUDE)) -> dict[str, Any]:  # fmt: skip
    """The change feed for one entity (with anything merged into it): what was learned about it and its links."""
    kg = _graph_on(request)
    if not await kg.summaries(ws.id, await _hidden(request, ws), entity_id=entity_id[:32], limit=1):
        raise HTTPException(404, "No such entity")
    return await _feed(request, ws, entity_id[:32], limit=limit, cursor=cursor, since=since, entity_type=None,
                       include=include)  # fmt: skip


async def _feed(request: Request, ws: WorkspaceContext, entity_id: str | None, *, limit: int, cursor: str | None,
                since: str | None, entity_type: str | None, include: str) -> dict[str, Any]:  # fmt: skip
    kg = _graph_on(request)
    if cursor:
        after: tuple[datetime, str] | None = decode_cursor(cursor)
    elif since:
        try:
            when = datetime.now(UTC) if since == "now" else datetime.fromisoformat(since)
        except ValueError as exc:
            raise HTTPException(400, "since is an ISO time (2026-12-01T09:00:00Z) or now") from exc
        after = (when if when.tzinfo else when.replace(tzinfo=UTC), "")
    else:
        after = None
    kinds = changes.KINDS if include == "all" else tuple(include.split(","))
    items, last = await changes.feed(kg, ws.id, await _hidden(request, ws), after=after, entity_id=entity_id,
                                     entity_type=entity_type, include=kinds, limit=limit)  # fmt: skip
    return {"data": items, "next_cursor": encode_cursor(*last) if last else None}


@router.get("/entities/{entity_id}/claims")
async def claims(request: Request, entity_id: str, ws: WorkspaceContext = VIEWER,
                 limit: int = Query(50, ge=1, le=200),
                 cursor: str | None = Query(None, max_length=400)) -> dict[str, Any]:  # fmt: skip
    """What each source said about the entity, newest first: the source, when, when it was true, its reliability
    grade, the scan it came from (with its cases) and, for a link, the entity at the other end."""
    kg = _graph_on(request)
    hidden = await _hidden(request, ws)
    if not await kg.summaries(ws.id, hidden, entity_id=entity_id[:32], limit=1):
        raise HTTPException(404, "No such entity")
    rows = await kg.claims_of(ws.id, entity_id[:32], hidden, limit=limit + 1,
                              after=decode_cursor(cursor) if cursor else None)  # fmt: skip
    scans = await _scans(request, ws, {r["investigation_id"] for r in rows[:limit] if r["investigation_id"]})
    items = [{**_public(r), "scan": scans.get(r["investigation_id"] or "")} for r in rows]
    last = (rows[limit - 1]["_at"], rows[limit - 1]["id"]) if len(rows) > limit else None
    return page(items, limit, last)


@router.get("/dns")
async def dns_history(request: Request, ws: WorkspaceContext = VIEWER,
                      name: str | None = Query(None, min_length=1, max_length=253,
                                               description="What this name pointed to (e.g. www.example.com)"),
                      value: str | None = Query(None, min_length=1, max_length=1000,
                                                description="Which names pointed to this address, host or text"),
                      zone: str | None = Query(None, min_length=1, max_length=253,
                                               description="Every name seen under this registered domain"),
                      ) -> dict[str, Any]:  # fmt: skip
    """The workspace's own DNS history (1.215.0): DNS answers its scans and brand-watch triage saw, each with
    when it was first and last seen. Give one of ``name``, ``value`` or ``zone``. Answers seen only by scans
    you can't open are left out."""
    if not request.app.state.settings.dns_history:
        raise HTTPException(404, "The DNS history isn't kept here (ARGUS_DNS_HISTORY)")
    given = [g for g in (name, value, zone) if g]
    if len(given) != 1:
        raise HTTPException(422, "Give one of name, value or zone")
    records = await request.app.state.dns_history.lookup(ws.id, await _hidden(request, ws), name=name or "",
                                                         value=value or "", zone=zone or "")  # fmt: skip
    return {"items": records, "count": len(records)}


def _index_on(request: Request) -> Any:
    if not request.app.state.settings.page_index:
        raise HTTPException(404, "The Argus Index isn't turned on here (ARGUS_PAGE_INDEX)")
    return request.app.state.index


@router.get("/index/status")
async def index_status(request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """Whether the Argus Index is on here, and how much of the workspace's evidence it has read."""
    if not request.app.state.settings.page_index:
        return {"enabled": False}
    return {"enabled": True, **await request.app.state.index.status(ws.id)}


@router.get("/index")
async def index_search(request: Request, ws: WorkspaceContext = VIEWER,
                       q: str = Query(..., min_length=1, max_length=500,
                                      description='Words, "exact phrases" and -left-out words'),
                       case_id: str | None = Query(None, max_length=32, description="Only this case"),
                       limit: int = Query(20, ge=1, le=100)) -> dict[str, Any]:  # fmt: skip
    """The Argus Index (1.216.0): pages captured as evidence in the workspace's cases, found by their words. Every
    word and phrase must be on the page. Pages in restricted cases you aren't on are left out."""
    found = await _index_on(request).search(ws.id, ws.principal.name, q, case_id=case_id, limit=limit)
    return {**found, "status": await request.app.state.index.status(ws.id)}


@router.get("/index/history")
async def index_history(request: Request, ws: WorkspaceContext = VIEWER,
                        url: str = Query(..., min_length=4, max_length=2048)) -> dict[str, Any]:  # fmt: skip
    """Every capture of an address you can see, oldest first, with the lines that changed each time."""
    items = await _index_on(request).history(ws.id, ws.principal.name, url)
    return {"items": items, "count": len(items)}


@router.get("/index/export")
async def index_export(request: Request, ws: WorkspaceContext = ANALYST,
                       url: str = Query(..., min_length=4, max_length=2048)) -> Response:  # fmt: skip
    """The captures of an address you can see as one WARC file. Each export is logged on every capture in it."""
    data, count = await _index_on(request).export(ws.id, ws.principal.name, url, by=ws.principal.name)
    if not count:
        raise HTTPException(404, "No capture of this address that you can see")
    return Response(data, media_type="application/warc",
                    headers={"Content-Disposition": 'attachment; filename="argus-captures.warc"',
                             "Argus-Captures": str(count)})  # fmt: skip


# ---------------------------------------------------------------------------- local copies of registers
def _register(request: Request, register: str) -> Any:
    store = request.app.state.registers
    if register not in store.enabled:
        raise HTTPException(404, "That register isn't copied here (ARGUS_REGISTERS)")
    return store


LINKED = {"companies_house": "companies_house_psc", "gleif": "gleif_parents"}


@router.get("/registers")
async def register_list(request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """The open registers this server keeps local copies of (1.218.0), with their licence and as-of date."""
    keep = ("register", "title", "publisher", "licence", "url", "loaded", "as_of", "records")
    items = [{k: r[k] for k in keep} for r in await request.app.state.registers.status() if r["enabled"]]
    return {"items": items}


@router.get("/registers/{register}/records")
async def register_records(request: Request, register: str, ws: WorkspaceContext = VIEWER,
                           name: str | None = Query(None, min_length=1, max_length=300),
                           id: str | None = Query(None, min_length=1, max_length=100),
                           removed: bool = Query(False, description="Include records the register no longer has"),
                           limit: int = Query(10, ge=1, le=100)) -> dict[str, Any]:  # fmt: skip
    """Records in a local copy, by id (company number, LEI, CIK) or by name (any case, accents and legal form).
    A company comes with its people with significant control, an LEI with its parent links, when those are copied."""
    if bool(name) == bool(id):
        raise HTTPException(422, "Give one of name or id")
    store = _register(request, register)
    items = await store.find(register, name=name, record_id=id, limit=limit, removed=removed)
    linked = LINKED.get(register)
    if linked and linked in store.enabled:
        for item in items:
            item["linked"] = await store.linked(linked, item["record_id"])
    return {"items": items, "count": len(items)}


@router.get("/registers/changes")
async def register_changes(request: Request, ws: WorkspaceContext = VIEWER,
                           register: str | None = Query(None, max_length=32),
                           id: str | None = Query(None, max_length=100, description="A record, or what hangs off it"),
                           since: datetime | None = Query(None), limit: int = Query(100, ge=1, le=1000)) -> dict[str, Any]:  # fmt: skip
    """What changed between imports: records added, changed (each field before and after), removed, restored."""
    if register:
        _register(request, register)
    items = await request.app.state.registers.changes(register=register, record_id=id, since=since, limit=limit)
    return {"items": items, "count": len(items)}


# ---------------------------------------------------------------------------- places
@router.get("/places")
async def place_lookup(request: Request, ws: WorkspaceContext = VIEWER,
                       q: str = Query(..., min_length=2, max_length=300, description="A place as written")) -> dict[str, Any]:  # fmt: skip
    """A place as Argus reads it (1.219.0): the town, region and country, and with GeoNames loaded the one place
    it most likely is, with its position and the other places of that name. Answered here: nothing is sent out."""
    return {"place": (await gazetteer.resolve(q)).public(), "gazetteer": local.ready("geonames") is not None}


# ---------------------------------------------------------------------------- cost per search
@router.get("/scoring/quality")
async def scoring_quality(request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """How well this workspace's candidate scores match its own decisions (1.225.0): precision of "likely",
    calibration error and Brier score for scoring v1 and v2, from every candidate marked theirs or not theirs.
    Searches in restricted cases are left out."""
    from argus.intel import scoring_quality as Q
    from argus.intel.subjects import scoring_version

    examples, searches = await Q.collect(request.app.state.db, ws.id)
    return {"scoring": scoring_version(), "searches": searches, **Q.report(examples)}


@router.get("/scoring/labelled")
async def scoring_labelled(request: Request, ws: WorkspaceContext = ANALYST) -> dict[str, Any]:
    """This workspace's decisions as a labelled set to keep or check with ``argus --scoring-check``: kinds of
    evidence and outcomes only, no names, addresses or links."""
    from argus.intel import scoring_quality as Q

    examples, _ = await Q.collect(request.app.state.db, ws.id)
    return Q.labelled_export(examples)


def _ratio_text(r: float) -> float:
    return round(r) if r >= 10 else round(r, 2) if r >= 0.1 else round(r, 3)


def _calibration_view(saved: dict[str, Any] | None) -> dict[str, Any]:
    from argus.intel import calibration as C
    from argus.intel import scoring
    from argus.intel.subjects import scoring_version

    saved = saved or {"enabled": True, "status": "defaults", "weights": {}, "shift": 0.0, "decisions": 0,
                      "fitted_at": None, "detail": {}, "id": None}  # fmt: skip
    kinds = [{"kind": k, "label": scoring.KINDS[k].label, "default_ratio": scoring.KINDS[k].ratio, "weight": w,
              "ratio": _ratio_text(scoring.KINDS[k].ratio ** w)}
             for k, w in sorted(saved["weights"].items()) if k in scoring.KINDS]  # fmt: skip
    return {**{k: v for k, v in saved.items() if k != "weights"}, "weights": kinds, "scoring": scoring_version(),
            "in_use": bool(saved["enabled"] and saved["status"] == "fitted" and scoring_version() == "v2"),
            "limits": {"weight": C.WEIGHT_BOUNDS, "shift": C.SHIFT_BOUNDS, "min_decisions": C.MIN_DECISIONS}}  # fmt: skip


@router.get("/scoring/calibration")
async def scoring_calibration(request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """This workspace's calibration of scoring v2 (1.226.0): each adjusted weight and the shift, fitted from its
    own decisions, how it did on decisions it wasn't fitted on, and whether it is in use."""
    from argus.intel import calibration as C

    return _calibration_view(await C.get(request.app.state.db, ws.id))


@router.post("/scoring/calibration/fit")
async def fit_scoring_calibration(request: Request, ws: WorkspaceContext = ADMIN) -> dict[str, Any]:
    """Fit this workspace's calibration again now, from its latest decisions (the scheduler does it every six
    hours)."""
    from argus.intel import calibration as C

    saved = await C.fit_workspace(request.app.state.db, ws.id)
    await audit(request, ws.principal, "scoring.calibrate", ws.id,
                details={"status": saved["status"], "decisions": saved["decisions"]})  # fmt: skip
    return _calibration_view(saved)


@router.put("/scoring/calibration")
async def set_scoring_calibration(request: Request, ws: WorkspaceContext = ADMIN,
                                  enabled: bool = Body(..., embed=True)) -> dict[str, Any]:  # fmt: skip
    """Turn this workspace's calibration on or off: off, the default weights apply at once."""
    from argus.intel import calibration as C

    saved = await C.save(request.app.state.db, ws.id, enabled=enabled)
    await audit(request, ws.principal, "scoring.calibration_" + ("on" if enabled else "off"), ws.id)
    return _calibration_view(saved)


@router.get("/costs")
async def cost_per_search(request: Request, ws: WorkspaceContext = VIEWER,
                          days: int = Query(30, ge=1, le=365)) -> dict[str, Any]:  # fmt: skip
    """What this workspace's searches cost (1.221.0): requests to outside sources, paid lookups and lookups
    answered by local copies, per search, this period against the one before. Numbers only."""
    from argus.storage.cost_repo import report

    return await report(request.app.state.db, days=days, workspace_id=ws.id)


# ---------------------------------------------------------------------------- names
@router.get("/names")
async def name_lookup(request: Request, ws: WorkspaceContext = VIEWER,
                      q: str = Query(..., min_length=2, max_length=200, description="A person's name"),
                      compare: str | None = Query(None, min_length=2, max_length=200,
                                                  description="Another name: how alike they are")) -> dict[str, Any]:  # fmt: skip
    """A name as Argus reads it (1.220.0): its forms in other scripts and spellings, its nicknames or full name, and
    whether it is common. With ``compare``, how alike the two names are, as the sanctions screen scores them."""
    from argus.intel.names import commonness, similarity
    from argus.intel.transliterate import variants

    out: dict[str, Any] = {"name": q, "commonness": commonness(q), "variants": variants(q)}
    if compare:
        out["compare"] = {"name": compare, "score": similarity(q, compare, kind="person")}
    return out


# ---------------------------------------------------------------------------- problem details
TITLES = {400: "Bad request", 401: "Sign in needed", 403: "Not allowed", 404: "Not found", 409: "Conflict",
          422: "Invalid input", 429: "Too many requests", 503: "Unavailable"}  # fmt: skip


def _is_v2(path: str) -> bool:
    return path == PREFIX or path.startswith(PREFIX + "/")


def problem(request: Request, status: int, detail: str, headers: dict[str, str] | None = None,
            **extra: Any) -> JSONResponse:  # fmt: skip
    body = {"type": "about:blank", "title": TITLES.get(status, "Error"), "status": status, "detail": detail,
            "instance": request.url.path, **extra}  # fmt: skip
    return JSONResponse(body, status_code=status, media_type=PROBLEM,
                        headers={**(headers or {}), "Argus-API-Version": VERSION})  # fmt: skip


def install(app: Any) -> None:
    """Problem-details errors for v2 paths; v1's errors stay as they are."""

    async def http_error(request: Request, exc: Exception) -> Any:
        assert isinstance(exc, StarletteHTTPException)  # noqa: S101 - registered for it
        if not _is_v2(request.url.path):
            return await http_exception_handler(request, exc)
        detail = exc.detail if isinstance(exc.detail, str) else TITLES.get(exc.status_code, "Error")
        return problem(request, exc.status_code, detail, getattr(exc, "headers", None))

    async def invalid(request: Request, exc: Exception) -> Any:
        assert isinstance(exc, RequestValidationError)  # noqa: S101 - registered for it
        if not _is_v2(request.url.path):
            return await request_validation_exception_handler(request, exc)
        errors = [{"field": ".".join(str(p) for p in e.get("loc", ())[1:]), "message": e.get("msg", "")}
                  for e in exc.errors()]  # fmt: skip
        return problem(request, 422, "Some of the input isn't valid", errors=errors)

    app.add_exception_handler(StarletteHTTPException, http_error)
    app.add_exception_handler(RequestValidationError, invalid)
    app.include_router(router)
