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
            "investigations": f"{PREFIX}/investigations"}, "docs": "/api/docs"}  # fmt: skip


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
