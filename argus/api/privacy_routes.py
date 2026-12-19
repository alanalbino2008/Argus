"""Data protection (1.242.0): personal-data requests, the records of processing, and a case's impact assessment.

Requests and the records of processing are for workspace administrators (in most organisations, whoever answers
for data protection). A request's searches and exports reach across the workspace, but restricted cases the
administrator isn't on are only counted (see :mod:`argus.privacy.requests`). Every search, export and erasure is
audited by the request's id, never with the person's details; an erasure can need a second administrator.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, audit, in_workspace, require_approval
from argus.privacy import dpia, ropa
from argus.privacy.requests import FIELDS, MAX_EACH, Finder, Person, RequestError
from argus.security.auth import Role

router = APIRouter(prefix="/api", tags=["data protection"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ADMIN = Depends(in_workspace(Role.ADMIN))
NO_STORE = {"Cache-Control": "no-store"}


class Identifiers(BaseModel):
    names: list[str] = Field(default_factory=list, max_length=MAX_EACH)
    emails: list[str] = Field(default_factory=list, max_length=MAX_EACH)
    phones: list[str] = Field(default_factory=list, max_length=MAX_EACH, description="With the country code")
    usernames: list[str] = Field(default_factory=list, max_length=MAX_EACH)
    wallets: list[str] = Field(default_factory=list, max_length=MAX_EACH)


class RequestCreate(BaseModel):
    kind: Literal["access", "erasure"]
    label: str = Field(min_length=2, max_length=300, description="How the request is referred to, e.g. its reference")
    identifiers: Identifiers
    received_at: datetime | None = Field(default=None, description="When it was received; the month runs from then")
    note: str = Field(default="", max_length=2000)


class RequestUpdate(BaseModel):
    status: Literal["open", "answered", "refused", "closed"] | None = None
    note: str | None = Field(default=None, max_length=2000)


def _requests(request: Request) -> Any:
    return request.app.state.data_requests


def _person(identifiers: dict[str, Any]) -> Person:
    try:
        return Person.of({k: [str(v)[:300] for v in identifiers.get(k) or []] for k in FIELDS})
    except RequestError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _get(request: Request, ws: WorkspaceContext, request_id: str) -> dict[str, Any]:
    found = await _requests(request).get(ws.id, request_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Request not found")
    return found


def _download(body: str, name: str, media: str) -> Response:
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:80]
    return Response(content=body, media_type=media,
                    headers={**NO_STORE, "Content-Disposition": f'attachment; filename="{safe}"'})  # fmt: skip


# --------------------------------------------------------------------------- requests
@router.post("/privacy/requests", status_code=201)
async def create_request(body: RequestCreate, request: Request, ws: WorkspaceContext = ADMIN):
    """Record a request and search for the person straight away."""
    identifiers = body.identifiers.model_dump()
    person = _person(identifiers)
    try:
        made = await _requests(request).create(ws.id, kind=body.kind, label=body.label, identifiers=person.values,
                                               received_at=body.received_at, note=body.note, by=ws.principal.name)  # fmt: skip
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    found = await Finder(request.app).find(ws.id, ws.principal.name, person)
    made = await _requests(request).update(ws.id, made["id"], by=ws.principal.name,
                                           outcome={"found": found["counts"]}) or made  # fmt: skip
    await audit(request, ws.principal, "privacy.request", made["id"],
                details={"kind": body.kind, "found": found["counts"]})  # fmt: skip
    return {"request": made, "found": found}


@router.get("/privacy/requests")
async def list_requests(request: Request, ws: WorkspaceContext = ADMIN):
    return await _requests(request).list(ws.id)


@router.get("/privacy/requests/{request_id}")
async def get_request(request_id: str, request: Request, ws: WorkspaceContext = ADMIN):
    """The request, and a fresh search: what the workspace holds about the person now."""
    made = await _get(request, ws, request_id)
    if made["status"] == "erased":
        return {"request": made, "found": None}
    found = await Finder(request.app).find(ws.id, ws.principal.name, _person(made["identifiers"]))
    await audit(request, ws.principal, "privacy.search", request_id, details={"found": found["counts"]})
    return {"request": made, "found": found}


@router.patch("/privacy/requests/{request_id}")
async def update_request(request_id: str, body: RequestUpdate, request: Request, ws: WorkspaceContext = ADMIN):
    made = await _get(request, ws, request_id)
    if made["status"] == "erased" and body.status not in (None, "closed"):
        raise HTTPException(status_code=409, detail="This request was answered by erasure; it can only be closed")
    if body.status == "refused" and not (body.note or made["note"]).strip():
        raise HTTPException(status_code=422, detail="Record why the request is refused (the exemption relied on)")
    updated = await _requests(request).update(ws.id, request_id, by=ws.principal.name, status=body.status,
                                              note=body.note)  # fmt: skip
    await audit(request, ws.principal, "privacy.request_update", request_id,
                details={"status": body.status} if body.status else None)  # fmt: skip
    return updated


@router.delete("/privacy/requests/{request_id}", status_code=204)
async def delete_request(request_id: str, request: Request, ws: WorkspaceContext = ADMIN):
    """Remove the record of a request (it holds the person's identifiers). The audit log keeps that it existed."""
    made = await _get(request, ws, request_id)
    if made["status"] == "open":
        raise HTTPException(status_code=409, detail="Answer, refuse or close the request before deleting it")
    await _requests(request).delete(ws.id, request_id)
    await audit(request, ws.principal, "privacy.request_delete", request_id)
    return Response(status_code=204)


@router.get("/privacy/requests/{request_id}/export")
async def export_request(request_id: str, request: Request, ws: WorkspaceContext = ADMIN):
    """Everything about the person that the administrator may see, as one JSON file: the answer to an access
    request (to be reviewed for third parties' data and exemptions before it is sent)."""
    made = await _get(request, ws, request_id)
    if made["status"] == "erased":
        raise HTTPException(status_code=409, detail="This person's data was erased; there is nothing to export")
    bundle = await Finder(request.app).export(ws.id, ws.principal.name, _person(made["identifiers"]))
    bundle = {**bundle, "request": {k: made[k] for k in ("id", "kind", "label", "received_at", "due_at")}}
    counts = {k: len(bundle[k]) for k in ("subjects", "items", "evidence", "comments", "scans", "findings")}
    await _requests(request).update(ws.id, request_id, by=ws.principal.name, outcome={"exported": counts})
    await audit(request, ws.principal, "privacy.export", request_id, details={"counts": counts})
    return _download(json.dumps(bundle, indent=2, default=str), f"personal-data-{request_id}.json", "application/json")


@router.get("/privacy/requests/{request_id}/erasure")
async def plan_erasure(request_id: str, request: Request, ws: WorkspaceContext = ADMIN):
    """What erasing would delete, what it leaves for someone to deal with by hand, and what it keeps and why."""
    made = await _get(request, ws, request_id)
    if made["status"] == "erased":
        raise HTTPException(status_code=409, detail="This request was already answered by erasure")
    return await Finder(request.app).plan_erasure(ws.id, ws.principal.name, _person(made["identifiers"]))


@router.post("/privacy/requests/{request_id}/erase")
async def erase_request(request_id: str, request: Request, ws: WorkspaceContext = ADMIN):
    """Erase what is about the person. Legal holds and restricted cases are respected; a workspace can protect
    this with two-person approval. The request then keeps only how many of each kind of identifier it had."""
    made = await _get(request, ws, request_id)
    if made["kind"] != "erasure":
        raise HTTPException(status_code=409, detail="This is an access request: record an erasure request to erase")
    if made["status"] == "erased":
        raise HTTPException(status_code=409, detail="This request was already answered by erasure")
    await require_approval(request, ws, "privacy.erase", request_id, f"Erase personal data ({made['label']})")
    result = await Finder(request.app).erase(ws.id, ws.principal.name, _person(made["identifiers"]))
    kept = {why: len(rows) for why, rows in result["kept"].items()}
    review = {kind: len(rows) for kind, rows in result["review"].items()}
    await _requests(request).update(ws.id, request_id, by=ws.principal.name, status="erased",
                                    outcome={"erased": result["erased"], "kept": kept, "review": review})  # fmt: skip
    await _requests(request).redact(ws.id, request_id)
    await audit(request, ws.principal, "privacy.erase", request_id,
                details={"erased": result["erased"], "kept": kept, "review": review})  # fmt: skip
    return result


# --------------------------------------------------------------------------- records of processing
@router.get("/privacy/ropa")
async def records_of_processing(request: Request, ws: WorkspaceContext = ADMIN, format: str = "json"):
    """The workspace's records of processing activities (GDPR Article 30), from its settings and cases as they are
    now. ``?format=csv`` gives one table for a spreadsheet register."""
    record = await ropa.build(request.app, ws.id)
    await audit(request, ws.principal, "privacy.ropa", ws.id, details={"format": format})
    if format == "csv":
        return _download(ropa.to_csv(record), "records-of-processing.csv", "text/csv")
    if format != "json":
        raise HTTPException(status_code=422, detail="Format is json or csv")
    return Response(content=json.dumps(record, indent=2), media_type="application/json", headers=NO_STORE)


# --------------------------------------------------------------------------- impact assessment
@router.get("/cases/{case_id}/dpia")
async def case_dpia(case_id: str, request: Request, ws: WorkspaceContext = VIEWER, format: str = "json"):
    """A draft data protection impact assessment for the case: the EDPB screening criteria answered from what the
    case shows, and the description, necessity questions and measures to complete. ``?format=md`` as Markdown."""
    case = await _case(request, ws, case_id)
    assessment = await dpia.assess(request.app, case)
    if format == "md":
        return _download(dpia.to_markdown(assessment), f"dpia-{case_id}.md", "text/markdown")
    if format != "json":
        raise HTTPException(status_code=422, detail="Format is json or md")
    return assessment
