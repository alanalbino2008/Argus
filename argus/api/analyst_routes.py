"""The AI analyst in a case: briefings and next steps, names and dates from the evidence, report drafts.

Nothing is sent until the investigator confirms it, every time: the request must say
``acknowledged: true``. The preview shows exactly how much will be sent, from which sources, and
what it will cost. Each evidence document sent is written to its chain-of-custody log, and the
request (task, size, route, not the content) to the audit log.

Suggestions are never added to the case automatically: the investigator reviews them and adds the
ones they accept through the ordinary case endpoints.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from argus.accounts import ai_billing, connect_client
from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, audit, in_workspace
from argus.intel import grounding
from argus.intel.analyst import AnalystError, Material, base_credits, build_material, check, document_text, price
from argus.intel.relationships import redact_protected
from argus.security.auth import Role
from argus.security.ratelimit import SlidingWindowLimiter

router = APIRouter(prefix="/api", tags=["analyst"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))
_limiter = SlidingWindowLimiter(limit=6, window=60, name="analyst")
Task = Literal["brief", "extract", "report"]


class AnalystRequest(BaseModel):
    task: Task
    acknowledged: bool = Field(
        default=False, description="Confirms the investigator agrees to send this case's material to Anthropic"
    )
    documents: list[str] | None = Field(
        default=None, max_length=500, description="Evidence to include (capture ids); default: all of it"
    )


async def _status(request: Request, workspace_id: str) -> dict[str, Any]:
    settings = request.app.state.settings
    via = connect_client.ai_access()
    charged = await ai_billing.billed_account(request.app, workspace_id) is not None
    return {
        "available": via is not None, "via": via, "model": settings.analyst_model or "newest Claude Opus",
        "effort": settings.analyst_effort, "max_characters": settings.analyst_max_chars,
        "credits": base_credits() if charged else None, "charged": charged,
    }  # fmt: skip


@router.get("/analyst")
async def analyst_status(request: Request, ws: WorkspaceContext = VIEWER):
    """Whether the AI analyst can be used here, and how it is reached."""
    return await _status(request, ws.id)


async def case_material(app: Any, case: dict[str, Any],
                        selected: list[str] | None) -> tuple[list[dict[str, Any]], Material]:  # fmt: skip
    """The case's items, and its labelled material for the analyst (protected people left out)."""
    documents = await case_documents(app, case["id"], selected)
    items, documents = redact_protected(await app.state.cases.items(case["id"]), documents)
    return items, build_material(case, items, documents, max_chars=app.state.settings.analyst_max_chars)


async def case_documents(app: Any, case_id: str, selected: list[str] | None = None) -> list[dict[str, Any]]:
    """The case's evidence with its readable text (``text`` None for photos and other files)."""
    repo = app.state.cases
    documents = []
    for capture in await repo.captures(case_id):
        if selected is not None and capture["id"] not in selected:
            continue
        files = await repo.files(capture["id"])  # read for the analyst; sending is logged by analyse()
        text = None
        if capture["kind"] == "web":
            if "text.txt" in files:
                text = files["text.txt"][1].decode("utf-8", "replace")
        else:
            for name, (media, data) in files.items():
                text = document_text(name, media, data)
                if text:
                    break
        documents.append({"id": capture["id"], "title": capture["title"], "url": capture.get("url"),
                          "captured_at": capture["captured_at"], "text": text})  # fmt: skip
    return documents


async def analyse(app: Any, case: dict[str, Any], task: str, *, by: str,
                  documents: list[str] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:  # fmt: skip
    """Run one analyst task over a case: (the checked answer, details for the audit log).

    Each evidence document sent is written to its chain of custody first. Raises AnalystError, with
    the audit details on ``exc.details``.
    """
    items, material = await case_material(app, case, documents)
    sent = [s for s in material.sources.values() if s["kind"] == "document"]
    via = connect_client.ai_access()
    for source in sent:  # the evidence leaves Argus: its chain of custody says where it went
        await app.state.cases.log(source["id"], by=by, action="sent for AI analysis",
                                  detail=f"{task}, to Anthropic (Claude)")  # fmt: skip
    details = {"task": task, "via": via, "characters": len(material.text), "documents": len(sent),
               "anonymous_case": case["opsec_mode"] == "anonymous"}  # fmt: skip
    try:
        answer = await ai_billing.run(app, case["workspace_id"], task, material.text, by=by)
    except AnalystError as exc:
        exc.details = {**details, "error": exc.detail[:200]}
        raise
    result = {
        "task": task, "via": answer["via"], "model": answer.get("model"), "cut_off": answer.get("cut_off", False),
        "credits": answer.get("credits"), "material": material.summary(),
        "result": check(task, answer["output"], material, items),
        "generated_at": datetime.now(UTC).isoformat(),
        # 1.227.0: what each reference stands for, kept with a draft saved to the case so it can be checked again
        "sources": source_map(material),
    }  # fmt: skip
    if task == "report":
        result["grounding"] = grounding.check(answer["output"], result["sources"])
    return result, {**details, "model": answer.get("model")}


def source_map(material: Material) -> dict[str, dict[str, Any]]:
    return {ref: {k: s[k] for k in ("kind", "id", "title")} for ref, s in material.sources.items()}


@router.get("/cases/{case_id}/analyst/preview")
async def analyst_preview(case_id: str, request: Request, task: Task = "brief", ws: WorkspaceContext = ANALYST):
    """What a request would send (size, sources, documents shortened or left out) and what it costs."""
    case = await _case(request, ws, case_id)
    _items, material = await case_material(request.app, case, None)
    status = await _status(request, ws.id)
    left = await ai_billing.quote(request.app, ws.id, task, len(material.text))
    return {
        **status, "task": task, "anonymous_case": case["opsec_mode"] == "anonymous", **material.summary(),
        "documents": [s["title"] for s in material.sources.values() if s["kind"] == "document"],
        "price": price(task, len(material.text)) if status["charged"] else 0,
        "credits_available": left["available"] if left else None,
    }  # fmt: skip


@router.post("/cases/{case_id}/analyst")
async def run_analyst(case_id: str, body: AnalystRequest, request: Request, ws: WorkspaceContext = ANALYST):
    """Run one analyst task over the case. Its suggestions are returned for review, never added."""
    if not body.acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that this case's material may be sent to Anthropic "
                                                    "(the company that makes Claude) for analysis")  # fmt: skip
    if connect_client.ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst needs a Claude API key: the owner adds it in the "
                                                    "owner console (AI analyst) or sets ARGUS_ANTHROPIC_API_KEY")  # fmt: skip
    if not await _limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many analyst requests; wait a minute")
    case = await _case(request, ws, case_id)
    try:
        result, details = await analyse(request.app, case, body.task, by=ws.principal.name, documents=body.documents)
    except AnalystError as exc:
        await audit(request, ws.principal, "case.analyst", case_id, details=exc.details)
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    await audit(request, ws.principal, "case.analyst", case_id, details=details)
    return result


# ---------------------------------------------------------------------------- grounded writing (1.227.0)


class Source(BaseModel):
    kind: Literal["document", "note", "entity", "link", "event", "scan"]
    id: str = Field(min_length=1, max_length=64)
    title: str = Field(default="", max_length=300)


class Draft(BaseModel):
    markdown: str = Field(max_length=50000)
    sources: dict[str, Source] = Field(default_factory=dict, max_length=2000)


class SavedDraft(Draft):
    task: Literal["report", "brief"] = "report"
    title: str = Field(default="", max_length=300)
    model: str | None = Field(default=None, max_length=100)
    generated_at: str | None = Field(default=None, max_length=40)


async def _present(request: Request, case_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[str]]:
    repo = request.app.state.cases
    items, captures = await repo.items(case_id), await repo.captures(case_id)
    return items, captures, grounding.present_ids(items, captures)


def _clean_sources(sources: dict[str, Source]) -> dict[str, dict[str, Any]]:
    out = {}
    for ref, src in sources.items():
        if not grounding.REF.fullmatch(f"[{ref}]"):
            raise HTTPException(status_code=422, detail=f"{ref!r:.20} isn't a reference like D1 or N2")
        out[ref] = src.model_dump()
    return out


@router.post("/cases/{case_id}/analyst/check")
async def check_draft(case_id: str, body: Draft, request: Request, ws: WorkspaceContext = VIEWER):
    """Each sentence of a draft and whether it cites the case: cited, uncited, a reference that isn't in the
    material, or something deleted from the case since. Nothing leaves Argus."""
    await _case(request, ws, case_id)
    _items, _captures, present = await _present(request, case_id)
    return grounding.check(body.markdown, _clean_sources(body.sources), present)


@router.post("/cases/{case_id}/analyst/notes", status_code=201)
async def save_draft(case_id: str, body: SavedDraft, request: Request, ws: WorkspaceContext = ANALYST):
    """Save an AI draft (a report or a briefing) as a note, marked as written by the AI analyst and keeping what
    each reference stands for. It can be edited like any note; exports check its citations every time."""
    case = await _case(request, ws, case_id)
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to change it")
    _items, _captures, present = await _present(request, case_id)
    sources = _clean_sources(body.sources)
    unknown = sorted({src["id"] for src in sources.values()} - present)
    if unknown:
        raise HTTPException(
            status_code=422, detail=f"{len(unknown)} source(s) aren't in this case: {', '.join(unknown[:5])}"
        )
    result = grounding.check(body.markdown, sources, present)
    title = body.title.strip() or ("Report draft (AI analyst)" if body.task == "report" else "AI analyst briefing")
    ai = {"task": body.task, "model": body.model, "generated_at": body.generated_at, "sources": sources,
          "saved_by": ws.principal.name}  # fmt: skip
    item = await request.app.state.cases.add_item(case_id, by=ws.principal.name, kind="note", title=title[:300],
                                                  body=body.markdown, data={"ai": ai})  # fmt: skip
    await audit(request, ws.principal, "case.analyst_note", case_id,
                details={"item": item["id"], "task": body.task, **result["counts"]})  # fmt: skip
    return {**item, "grounding": result}


@router.post("/cases/{case_id}/analyst/export")
async def export_draft(case_id: str, body: Draft, request: Request, ws: WorkspaceContext = ANALYST):
    """A draft as Markdown to take out of Argus, with a list of its sources. Refused (409) while any sentence
    cites nothing in the case, or something that isn't there."""
    await _case(request, ws, case_id)
    _items, _captures, present = await _present(request, case_id)
    sources = _clean_sources(body.sources)
    result = grounding.check(body.markdown, sources, present)
    await audit(request, ws.principal, "case.analyst_export", case_id,
                outcome="success" if result["exportable"] else "failure", details=result["counts"])  # fmt: skip
    if not result["exportable"]:
        raise HTTPException(
            status_code=409,
            detail=grounding.refusal(
                [
                    {
                        "note": None,
                        "title": "This draft",
                        "counts": result["counts"],
                        "sentences": grounding.problems(result),
                    }
                ]
            ),
        )
    return {
        "markdown": body.markdown.rstrip() + "\n" + grounding.sources_appendix(body.markdown, sources),
        "grounding": result,
    }
