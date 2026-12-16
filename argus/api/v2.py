"""API v2 (preview, 1.207.0): the conventions Argus 2.0's API is built on, with the first resources.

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
"""

from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import and_, or_, select
from starlette.exceptions import HTTPException as StarletteHTTPException

from argus.api.deps import WorkspaceContext, in_workspace
from argus.core.models import EntityType
from argus.knowledge import access
from argus.security.auth import Role
from argus.storage.case_repo import visible
from argus.storage.db import CaseRow, InvestigationRow

PREFIX = "/api/v2"
VERSION = "2"
PROBLEM = "application/problem+json"


def _versioned(response: Response) -> None:
    response.headers["Argus-API-Version"] = VERSION


router = APIRouter(prefix=PREFIX, tags=["v2 (preview)"], dependencies=[Depends(_versioned)])
VIEWER = Depends(in_workspace(Role.VIEWER))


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
    """What v2 offers so far. v2 is a preview: resources are added through the 1.2xx releases and it is stable
    from Argus 2.0.0."""
    return {"version": 2, "status": "preview", "resources": {"cases": f"{PREFIX}/cases",
            "investigations": f"{PREFIX}/investigations", "entities": f"{PREFIX}/entities"},
            "docs": "/api/docs"}  # fmt: skip


@router.get("/investigations")
async def investigations(request: Request, ws: WorkspaceContext = VIEWER, limit: int = Query(50, ge=1, le=200),
                         cursor: str | None = Query(None, max_length=400),
                         status: str | None = Query(None, pattern="^[a-z]{1,16}$")) -> dict[str, Any]:  # fmt: skip
    """Scans, newest first."""
    row = InvestigationRow
    stmt = (select(row.id, row.target, row.target_type, row.status, row.created_at, row.completed_at, row.node_count,
                   row.edge_count).where(row.workspace_id == ws.id)
            .order_by(row.created_at.desc(), row.id.desc()).limit(limit + 1))  # fmt: skip
    if (after := _after(row.created_at, row.id, cursor)) is not None:
        stmt = stmt.where(after)
    if status:
        stmt = stmt.where(row.status == status)
    async with request.app.state.db.session() as s:
        rows = (await s.execute(stmt)).all()
    items = [{"id": r.id, "target": r.target, "target_type": r.target_type, "status": r.status,
              "created_at": _iso(r.created_at), "completed_at": _iso(r.completed_at),
              "entities": r.node_count, "links": r.edge_count} for r in rows]  # fmt: skip
    last = (rows[limit - 1].created_at, rows[limit - 1].id) if len(rows) > limit else None
    return page(items, limit, last)


@router.get("/cases")
async def cases(request: Request, ws: WorkspaceContext = VIEWER, limit: int = Query(50, ge=1, le=200),
                cursor: str | None = Query(None, max_length=400)) -> dict[str, Any]:  # fmt: skip
    """Cases this person may see, newest first. Restricted cases they aren't on are left out, as in v1."""
    who = ws.principal.name
    found: list[CaseRow] = []
    after = cursor
    async with request.app.state.db.session() as s:
        while len(found) <= limit:  # restricted cases are filtered after reading: read until the page is full
            stmt = (select(CaseRow).where(CaseRow.workspace_id == ws.id)
                    .order_by(CaseRow.created_at.desc(), CaseRow.id.desc()).limit(limit + 1))  # fmt: skip
            if (where := _after(CaseRow.created_at, CaseRow.id, after)) is not None:
                stmt = stmt.where(where)
            batch = (await s.scalars(stmt)).all()
            found += [c for c in batch if visible(c, who)]
            if len(batch) <= limit:
                break
            after = encode_cursor(batch[-1].created_at, batch[-1].id)
    items = [{"id": c.id, "title": c.title, "status": c.status, "restricted": bool(c.restricted),
              "tags": list(c.tags or []), "created_by": c.created_by, "created_at": _iso(c.created_at),
              "updated_at": _iso(c.updated_at)} for c in found]  # fmt: skip
    last = (found[limit - 1].created_at, found[limit - 1].id) if len(found) > limit else None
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
    return {**_public(found[0]), "found_in": [{**scans[x["investigation_id"]], "sources": x["sources"],
            "first": x["first"], "last": x["last"]} for x in sightings if x["investigation_id"] in scans],
            "cases": list(cases.values())}  # fmt: skip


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
