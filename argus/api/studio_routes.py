"""The report studio (1.238.0): reports written from a case, with findings and their citations, redaction for
sharing, and export to HTML (signed), PDF and Word. See :mod:`argus.reports.studio`."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any, Literal

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from argus.api.case_report_routes import _slug, readiness_of, report_signer
from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, audit, in_workspace
from argus.i18n import translate
from argus.intel import ach, grounding
from argus.reports import studio
from argus.security.auth import Role
from argus.storage.studio_repo import DraftLimit, StaleDraft

router = APIRouter(prefix="/api", tags=["cases"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))

FORMATS = {
    "html": ("text/html; charset=utf-8", "html"),
    "pdf": ("application/pdf", "pdf"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx"),
}


class DraftIn(BaseModel):
    title: str = Field("", max_length=300)
    template: Literal["summary", "due_diligence", "brief", "blank"] = "summary"
    language: str = Field("en", max_length=8)  # the template's headings and hints come in it (1.239.0)


class DraftEdit(BaseModel):
    version: int = Field(..., ge=1)
    title: str | None = Field(None, max_length=300)
    blocks: list[dict[str, Any]] | None = Field(None, max_length=studio.MAX_BLOCKS)
    redactions: list[str] | None = Field(None, max_length=studio.MAX_TERMS)


def _studio(request: Request) -> Any:
    return request.app.state.studio


async def _material(request: Request, case_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]],
                                                              list[dict[str, Any]]]:  # fmt: skip
    """The case's items, evidence and questions (each question with its analysis)."""
    repo = request.app.state.cases
    questions = [{**q, "analysis": ach.analyse(q)} for q in await request.app.state.board.questions(case_id)]
    return await repo.items(case_id), await repo.captures(case_id), questions


async def _check_refs(
    request: Request, case_id: str, blocks: list[dict[str, Any]], before: list[dict[str, Any]]
) -> None:
    """What a draft newly points at must be in the case. Pointers already saved are kept even if what they point at
    has since been removed (the report then says so)."""
    known = {(r["type"], r["id"]) for r in studio.refs_of(before)}
    new = [r for r in studio.refs_of(blocks) if (r["type"], r["id"]) not in known]
    if not new:
        return
    items, captures, questions = await _material(request, case_id)
    present = {("item", i["id"]) for i in items} | {("capture", c["id"]) for c in captures}
    present |= {("question", q["id"]) for q in questions}
    if any((r["type"], r["id"]) not in present for r in new):
        raise HTTPException(status_code=404, detail="Something the report points at is not in this case")


def _title(value: str, template: str, language: str = "en") -> str:
    return " ".join(value.split()) or translate(studio.TEMPLATES[template][0], language)


async def _document(request: Request, ws: WorkspaceContext, case: dict[str, Any], draft: dict[str, Any], *,
                    redact: bool, ready: bool = False) -> dict[str, Any]:  # fmt: skip
    items, captures, questions = await _material(request, case["id"])
    readiness = await readiness_of(request, case["id"], items) if ready else None
    return studio.compose(draft, case=case, items=items, captures=captures, questions=questions, redact=redact,
                          readiness=readiness, by=ws.principal.name)  # fmt: skip


@router.get("/report-templates")
async def studio_report_templates(language: str = Query("en", max_length=8), ws: WorkspaceContext = VIEWER):
    return {"templates": [{"id": key, "title": translate(title, language),
                           "sections": [translate(h, language) for h, _ in sections]}
                          for key, (title, sections) in studio.TEMPLATES.items()]}  # fmt: skip


@router.get("/cases/{case_id}/reports")
async def studio_list_drafts(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    await _case(request, ws, case_id)
    drafts = await _studio(request).drafts(case_id)
    return {"reports": [{k: d[k] for k in ("id", "title", "template", "version", "updated_by", "updated_at")}
                        for d in drafts], "can_write": ws.role.rank >= Role.ANALYST.rank}  # fmt: skip


@router.post("/cases/{case_id}/reports", status_code=201)
async def studio_add_draft(case_id: str, body: DraftIn, request: Request, ws: WorkspaceContext = ANALYST):
    await _case(request, ws, case_id)
    try:
        draft = await _studio(request).create(workspace_id=ws.id, case_id=case_id, by=ws.principal.name,
                                              title=_title(body.title, body.template, body.language),
                                              template=body.template,
                                              blocks=studio.from_template(body.template, body.language))  # fmt: skip
    except DraftLimit as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await audit(request, ws.principal, "case.report_draft_add", case_id,
                details={"report": draft["id"], "template": body.template})  # fmt: skip
    return draft


@router.get("/cases/{case_id}/reports/{draft_id}")
async def studio_get_draft(case_id: str, draft_id: str, request: Request, ws: WorkspaceContext = VIEWER,
                    redact: bool = False):  # fmt: skip
    """The draft, and the document it makes (``document``: each block with its citation marks, and the numbered
    sources), redacted for sharing when ``redact`` is true."""
    case = await _case(request, ws, case_id)
    draft = await _studio(request).get(draft_id, case_id)
    if draft is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return {**draft, "document": await _document(request, ws, case, draft, redact=redact),
            "can_write": ws.role.rank >= Role.ANALYST.rank}  # fmt: skip


@router.patch("/cases/{case_id}/reports/{draft_id}")
async def studio_save_draft(
    case_id: str, draft_id: str, body: DraftEdit, request: Request, ws: WorkspaceContext = ANALYST
):
    """Save the title, the blocks or the redactions, made to ``version``. If someone saved since, 409 with the
    report as it is now (``detail.current``)."""
    case = await _case(request, ws, case_id)
    current = await _studio(request).get(draft_id, case_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Report not found")
    changes: dict[str, Any] = {}
    try:
        if body.blocks is not None:
            changes["blocks"] = studio.clean_blocks(body.blocks)
            await _check_refs(request, case_id, changes["blocks"], current["blocks"])
        if body.redactions is not None:
            changes["redactions"] = studio.clean_terms(body.redactions)
    except studio.DraftError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.title is not None:
        changes["title"] = _title(body.title, current["template"])
    if not changes:
        raise HTTPException(status_code=422, detail="Nothing to change")
    try:
        draft = await _studio(request).save(draft_id, case_id, version=body.version, by=ws.principal.name,
                                            changes=changes)  # fmt: skip
    except StaleDraft as exc:
        raise HTTPException(status_code=409, detail={"message": str(exc), "current": exc.current}) from exc
    if draft is None:
        raise HTTPException(status_code=404, detail="Report not found")
    await audit(request, ws.principal, "case.report_draft_update", case_id,
                details={"report": draft_id, "fields": sorted(changes), "version": draft["version"]})  # fmt: skip
    return {**draft, "document": await _document(request, ws, case, draft, redact=False)}


@router.delete("/cases/{case_id}/reports/{draft_id}", status_code=204)
async def studio_delete_draft(case_id: str, draft_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    await _case(request, ws, case_id)
    if not await _studio(request).delete(draft_id, case_id):
        raise HTTPException(status_code=404, detail="Report not found")
    await audit(request, ws.principal, "case.report_draft_delete", case_id, details={"report": draft_id})


@router.get("/cases/{case_id}/reports/{draft_id}/export")
async def studio_export_draft(case_id: str, draft_id: str, request: Request, ws: WorkspaceContext = VIEWER,
                       format: Literal["html", "pdf", "docx"] = Query("html"), redact: bool = False):  # fmt: skip
    """The report as a file. HTML is signed like the case report; every format's SHA-256 is returned in
    ``X-Argus-Report-SHA256`` and recorded in the audit log. Refused (409) while a note the AI analyst wrote, that
    the report cites, has a sentence that cites nothing in the case."""
    case = await _case(request, ws, case_id)
    draft = await _studio(request).get(draft_id, case_id)
    if draft is None:
        raise HTTPException(status_code=404, detail="Report not found")
    items, captures, _ = await _material(request, case_id)
    cited = {r["id"] for r in studio.refs_of(draft["blocks"]) if r["type"] == "item"}
    for q in await request.app.state.board.questions(case_id):  # a cited question cites its evidence in turn
        if any(r["type"] == "question" and r["id"] == q["id"] for r in studio.refs_of(draft["blocks"])):
            cited |= {e["ref"]["id"] for e in q.get("evidence") or [] if (e.get("ref") or {}).get("type") == "item"}
    blocked = [b for b in grounding.blocking(items, captures) if b.get("note") in cited]
    if blocked:
        await audit(request, ws.principal, "case.report_export", case_id, outcome="failure",
                    details={"report": draft_id, "ungrounded_notes": len(blocked)})  # fmt: skip
        raise HTTPException(status_code=409, detail=grounding.refusal(blocked))
    generated_at = datetime.now(UTC)
    doc = await _document(request, ws, case, draft, redact=redact, ready=True)
    media, ext = FORMATS[format]
    key_id = ""
    if format == "html":
        signer = await report_signer(request)
        data = signer.sign(studio.to_html(doc, tags=signer.tags())).encode()
        key_id = signer.key_id
    elif format == "pdf":
        data = await anyio.to_thread.run_sync(lambda: studio.to_pdf(doc))
    else:
        data = await anyio.to_thread.run_sync(lambda: studio.to_docx(doc))
    digest = hashlib.sha256(data).hexdigest()
    await audit(request, ws.principal, "case.report_export", case_id,
                details={"report": draft_id, "format": format, "redacted": redact, "sha256": digest,
                         "bytes": len(data), "sources": len(doc["sources"]), "key_id": key_id or None})  # fmt: skip
    name = f"argus-report-{_slug(draft['title'])}{'-redacted' if redact else ''}-{generated_at:%Y%m%d}.{ext}"
    headers = {"Content-Disposition": f'attachment; filename="{name}"', "X-Argus-Report-SHA256": digest,
               "Cache-Control": "no-store"}  # fmt: skip
    if key_id:
        headers["X-Argus-Report-Key"] = key_id
        headers["Content-Security-Policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'"
    return Response(data, media_type=media, headers=headers)
