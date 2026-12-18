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

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from argus.accounts import ai_billing, connect_client
from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, ai_gate, audit, in_workspace
from argus.intel import grounding, planner, translation
from argus.intel.analyst import AnalystError, Material, base_credits, build_material, check, document_text, price
from argus.intel.relationships import redact_protected
from argus.security.auth import Role
from argus.security.ratelimit import SlidingWindowLimiter

router = APIRouter(prefix="/api", tags=["analyst"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))
ADMIN = Depends(in_workspace(Role.ADMIN))
_limiter = SlidingWindowLimiter(limit=6, window=60, name="analyst")
Task = Literal["brief", "extract", "report"]
PreviewTask = Literal["brief", "extract", "report", "verify", "plan"]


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
    policy = await ai_billing.policy(request.app, workspace_id)
    return {
        "available": via is not None, "via": via, "model": settings.analyst_model or "newest Claude Opus",
        "effort": settings.analyst_effort, "max_characters": settings.analyst_max_chars,
        "credits": base_credits() if charged else None, "charged": charged,
        # 1.229.0: AI is opt-in per workspace, within a monthly budget, and may need a second administrator
        "enabled": policy["enabled"], "monthly_budget_usd": policy["monthly_budget_usd"],
        "spent_usd": policy["spent_usd"], "budget_left_usd": policy["budget_left_usd"],
        "approval": await request.app.state.approvals.protects(workspace_id, "ai.send"),
    }  # fmt: skip


@router.get("/analyst")
async def analyst_status(request: Request, ws: WorkspaceContext = VIEWER):
    """Whether the AI analyst can be used here, and how it is reached."""
    return await _status(request, ws.id)


class AiPolicy(BaseModel):
    enabled: bool = Field(description="Whether this workspace may send material to the AI analyst")
    monthly_budget_usd: float | None = Field(
        default=None, ge=0, le=1_000_000, description="Most it may spend on AI each calendar month (US$); none: no cap"
    )


@router.get("/ai/policy")
async def ai_policy(request: Request, ws: WorkspaceContext = VIEWER):
    """Whether this workspace uses AI, its monthly budget, and this month's spend and requests (1.229.0)."""
    found = await ai_billing.policy(request.app, ws.id)
    return {**found, "approval": await request.app.state.approvals.protects(ws.id, "ai.send"),
            "server_default": "on" if request.app.state.ai_policy.default_on else "off"}  # fmt: skip


@router.put("/ai/policy")
async def set_ai_policy(body: AiPolicy, request: Request, ws: WorkspaceContext = ADMIN):
    """Turn AI on or off for this workspace and set its monthly budget (administrators)."""
    before = await request.app.state.ai_policy.get(ws.id)
    await request.app.state.ai_policy.set(ws.id, enabled=body.enabled, monthly_budget_usd=body.monthly_budget_usd,
                                          by=ws.principal.name)  # fmt: skip
    await audit(request, ws.principal, "ai.policy", ws.id,
                details={"enabled": body.enabled, "monthly_budget_usd": body.monthly_budget_usd,
                         "was_enabled": before["enabled"], "was_budget_usd": before["monthly_budget_usd"]})  # fmt: skip
    return await ai_policy(request, ws)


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


async def analyse(app: Any, case: dict[str, Any], task: str, *, by: str, documents: list[str] | None = None,
                  draft: tuple[str, dict[str, dict[str, Any]]] | None = None, goal: str = "",
                  ) -> tuple[dict[str, Any], dict[str, Any]]:  # fmt: skip
    """Run one analyst task over a case: (the checked answer, details for the audit log).

    Each evidence document sent is written to its chain of custody first. Raises AnalystError, with
    the audit details on ``exc.details``.
    """
    items, material = await case_material(app, case, documents)
    extra, checked, present = "", None, set()
    to_verify: list[dict[str, Any]] = []
    if task == "verify":  # 1.228.0: a draft, checked sentence by sentence against the material it cites
        markdown, draft_sources = draft or ("", {})
        captures = await app.state.cases.captures(case["id"])
        present = grounding.present_ids(await app.state.cases.items(case["id"]), captures)  # not the redacted items
        checked = grounding.check(markdown, draft_sources, present)
        extra, to_verify = grounding.draft_for_verification(checked, draft_sources, material.sources)
        if not to_verify:
            raise AnalystError(422, "Nothing to verify: no sentence of this draft cites the case yet")
    runs: list[dict[str, Any]] = []
    if task == "plan":  # 1.230.0: the playbooks it may propose, the runs already done, and the goal
        runs = await app.state.playbooks.for_case(case["id"])
        extra = planner.plan_context(goal, runs)
    sent = [s for s in material.sources.values() if s["kind"] == "document"]
    via = connect_client.ai_access()
    for source in sent:  # the evidence leaves Argus: its chain of custody says where it went
        await app.state.cases.log(source["id"], by=by, action="sent for AI analysis",
                                  detail=f"{task}, to Anthropic (Claude)")  # fmt: skip
    details = {"task": task, "via": via, "characters": len(material.text), "documents": len(sent),
               "anonymous_case": case["opsec_mode"] == "anonymous"}  # fmt: skip
    try:
        answer = await ai_billing.run(app, case["workspace_id"], task, material.text, by=by, extra=extra)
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
    if task == "verify" and draft is not None and checked is not None:
        found = grounding.verification(answer["output"], to_verify, material.sources, model=answer.get("model"))
        result["result"] = found
        result["grounding"] = grounding.check(draft[0], draft[1], present, set(found["contradicted"]))
        details = {**details, "sentences": len(to_verify), **{f"verdict_{k}": v for k, v in found["counts"].items()}}
    if task == "plan":
        web_ids = {c["id"] for c in await app.state.cases.captures(case["id"]) if c.get("kind") == "web"}
        result["result"] = planner.check(answer["output"], material, runs=runs, available=planner.available(),
                                         web_ids=web_ids, anonymous=case["opsec_mode"] == "anonymous")  # fmt: skip
        steps = result["result"]["steps"]
        details = {**details, "steps": len(steps), "people_data": sum(s["people_data"] for s in steps),
                   "paid": sum(bool(s["paid"]) for s in steps)}  # fmt: skip
    return result, {**details, "model": answer.get("model")}


def source_map(material: Material) -> dict[str, dict[str, Any]]:
    return {ref: {k: s[k] for k in ("kind", "id", "title")} for ref, s in material.sources.items()}


@router.get("/cases/{case_id}/analyst/preview")
async def analyst_preview(case_id: str, request: Request, task: PreviewTask = "brief",
                          extra_chars: int = Query(default=0, ge=0, le=60000), ws: WorkspaceContext = ANALYST):  # fmt: skip
    """What a request would send (size, sources, documents shortened or left out) and what it costs.
    ``extra_chars``: the size of a draft sent with it, to verify."""
    case = await _case(request, ws, case_id)
    _items, material = await case_material(request.app, case, None)
    status = await _status(request, ws.id)
    left = await ai_billing.quote(request.app, ws.id, task, len(material.text) + extra_chars)
    return {
        **status, "task": task, "anonymous_case": case["opsec_mode"] == "anonymous", **material.summary(),
        "documents": [s["title"] for s in material.sources.values() if s["kind"] == "document"],
        "price": price(task, len(material.text) + extra_chars) if status["charged"] else 0,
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
    await ai_gate(
        request, ws, f"{case_id}:{body.task}", f"Send the case {case['title'][:80]} to the AI analyst ({body.task})"
    )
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
    contradicted: list[str] = Field(default_factory=list, max_length=2000,
                                    description="Sentences a verification found contradicted (1.228.0)")  # fmt: skip


class SavedDraft(Draft):
    task: Literal["report", "brief"] = "report"
    title: str = Field(default="", max_length=300)
    model: str | None = Field(default=None, max_length=100)
    generated_at: str | None = Field(default=None, max_length=40)


async def _present(request: Request, case_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[str]]:
    repo = request.app.state.cases
    items, captures = await repo.items(case_id), await repo.captures(case_id)
    return items, captures, grounding.present_ids(items, captures)


def _keys(sentences: list[str]) -> set[str]:
    return {grounding.key(s[:2000]) for s in sentences}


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
    return grounding.check(body.markdown, _clean_sources(body.sources), present, _keys(body.contradicted))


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
            status_code=422,
            detail=f"{len(unknown)} source(s) aren't in this case, or are drafts by the AI analyst: "
            f"{', '.join(unknown[:5])}",
        )
    found = sorted(_keys(body.contradicted))
    result = grounding.check(body.markdown, sources, present, set(found))
    title = body.title.strip() or ("Report draft (AI analyst)" if body.task == "report" else "AI analyst briefing")
    ai: dict[str, Any] = {"task": body.task, "model": body.model, "generated_at": body.generated_at, "sources": sources,
          "saved_by": ws.principal.name}  # fmt: skip
    if found:  # a verification of the unsaved draft found these contradicted: they still stop exports (1.228.0)
        ai["verification"] = {"contradicted": found, "counts": {"contradicted": len(found)}, "sentences": [],
                              "conflicts": [], "gaps": [], "at": datetime.now(UTC).isoformat(), "carried": True}  # fmt: skip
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
    result = grounding.check(body.markdown, sources, present, _keys(body.contradicted))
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


class VerifyRequest(BaseModel):
    markdown: str = Field(default="", max_length=50000)
    sources: dict[str, Source] = Field(default_factory=dict, max_length=2000)
    note: str | None = Field(default=None, max_length=64, description="An AI note to verify (its saved text is used)")
    acknowledged: bool = Field(
        default=False, description="Confirms the investigator agrees to send this case's material to Anthropic"
    )


@router.post("/cases/{case_id}/analyst/verify")
async def verify_draft(case_id: str, body: VerifyRequest, request: Request, ws: WorkspaceContext = ANALYST):
    """Check a draft sentence by sentence against the material it cites (1.228.0): supported, partly, not
    supported or contradicted, each with the passage it rests on, looked up in the material by Argus. Also the
    conflicts in the material and the gaps a reader would ask about. A sentence found contradicted, with a passage
    that is really there, stops exports until it is changed. Verifying a saved AI note keeps the result on it."""
    if not body.acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that this case's material and the draft may be sent to "
                                                    "Anthropic (the company that makes Claude) to verify it")  # fmt: skip
    if connect_client.ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst needs a Claude API key: the owner adds it in the "
                                                    "owner console (AI analyst) or sets ARGUS_ANTHROPIC_API_KEY")  # fmt: skip
    if not await _limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many analyst requests; wait a minute")
    case = await _case(request, ws, case_id)
    note = None
    if body.note:
        items = await request.app.state.cases.items(case_id)
        note = next((i for i in grounding.ai_notes(items) if i["id"] == body.note), None)
        if note is None:
            raise HTTPException(status_code=404, detail="No note drafted by the AI analyst with that id in this case")
        if case["status"] != "open":
            raise HTTPException(status_code=409, detail="Reopen the case to change it")
        markdown, sources = note.get("body") or "", note["data"]["ai"].get("sources") or {}
    else:
        markdown, sources = body.markdown, _clean_sources(body.sources)
    await ai_gate(
        request, ws, f"{case_id}:verify", f"Send the case {case['title'][:80]} and a draft to the AI analyst to verify"
    )
    try:
        result, details = await analyse(request.app, case, "verify", by=ws.principal.name, draft=(markdown, sources))
    except AnalystError as exc:
        await audit(request, ws.principal, "case.analyst", case_id, details=exc.details)
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    if note is not None:
        data = {**(note.get("data") or {})}
        data["ai"] = {**data["ai"], "verification": grounding.stored(result["result"], markdown)}
        await request.app.state.cases.update_item(note["id"], case_id, data=data)
        details = {**details, "item": note["id"]}
    await audit(request, ws.principal, "case.analyst", case_id, details=details)
    return {**result, "note": note["id"] if note else None}


# ---------------------------------------------------------------------------- translating evidence (1.231.0)
Language = Literal[translation.LANGUAGES]  # type: ignore[valid-type]


class TranslateRequest(BaseModel):
    to: Language = "English"
    acknowledged: bool = Field(
        default=False, description="Confirms the investigator agrees to send this document to Anthropic"
    )


class SavedTranslation(BaseModel):
    to: Language = "English"
    language: str = Field(default="", max_length=60)
    paragraphs: list[str] = Field(min_length=1, max_length=2000)
    model: str | None = Field(default=None, max_length=100)
    generated_at: str | None = Field(default=None, max_length=40)


async def _document(request: Request, ws: WorkspaceContext, case_id: str,
                    capture_id: str) -> tuple[dict[str, Any], dict[str, Any], list[str], bool]:  # fmt: skip
    case = await _case(request, ws, case_id)
    found = await case_documents(request.app, case_id, [capture_id])
    if not found:
        raise HTTPException(status_code=404, detail="No evidence with that id in this case")
    _items, found = redact_protected(await request.app.state.cases.items(case_id), found)  # protected people blanked
    if not (found[0]["text"] or "").strip():
        raise HTTPException(
            status_code=422, detail="This evidence has no text to translate (a photo, or an empty file)"
        )
    paras, shortened = translation.paragraphs(found[0]["text"])
    return case, found[0], paras, shortened


@router.get("/cases/{case_id}/evidence/{capture_id}/translation/preview")
async def translation_preview(case_id: str, capture_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """What translating this document would send, and what it costs."""
    _, doc, paras, shortened = await _document(request, ws, case_id, capture_id)
    status = await _status(request, ws.id)
    chars = sum(map(len, paras))
    left = await ai_billing.quote(request.app, ws.id, "translate", chars)
    return {**status, "title": doc["title"], "characters": chars, "paragraphs": len(paras), "shortened": shortened,
            "price": price("translate", chars) if status["charged"] else 0,
            "credits_available": left["available"] if left else None}  # fmt: skip


@router.post("/cases/{case_id}/evidence/{capture_id}/translation")
async def translate_document(case_id: str, capture_id: str, body: TranslateRequest, request: Request,
                             ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Translate one document, paragraph by paragraph. Argus checks that every paragraph came back and that its
    numbers (dates, amounts, phone and reference numbers) are unchanged. The original stays the evidence."""
    if not body.acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that this document may be sent to Anthropic (the company "
                                                    "that makes Claude) to be translated")  # fmt: skip
    if connect_client.ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst needs a Claude API key: the owner adds it in the "
                                                    "owner console (AI analyst) or sets ARGUS_ANTHROPIC_API_KEY")  # fmt: skip
    if not await _limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many analyst requests; wait a minute")
    case, doc, paras, shortened = await _document(request, ws, case_id, capture_id)
    await ai_gate(request, ws, f"{case_id}:translate:{capture_id}",
                  f"Send {doc['title'][:80]} to the AI analyst to translate into {body.to}")  # fmt: skip
    text = translation.material(doc["title"], paras)
    details = {"task": "translate", "capture": capture_id, "characters": len(text), "to": body.to,
               "via": connect_client.ai_access(), "anonymous_case": case["opsec_mode"] == "anonymous"}  # fmt: skip
    await request.app.state.cases.log(capture_id, by=ws.principal.name, action="sent for AI translation",
                                      detail=f"into {body.to}, to Anthropic (Claude)")  # fmt: skip
    try:
        answer = await ai_billing.run(request.app, ws.id, "translate", text, by=ws.principal.name,
                                      extra=translation.instruction(body.to))  # fmt: skip
    except AnalystError as exc:
        await audit(request, ws.principal, "case.analyst", case_id, details={**details, "error": exc.detail[:200]})
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    result = translation.check(answer["output"], paras)
    await audit(request, ws.principal, "case.analyst", case_id,
                details={**details, "model": answer.get("model"), "language": result["language"],
                         "paragraphs": len(paras), "missing": len(result["missing"]),
                         "numbers_differ": len(result["numbers_differ"])})  # fmt: skip
    return {**result, "capture": {"id": capture_id, "title": doc["title"]}, "to": body.to, "shortened": shortened,
            "model": answer.get("model"), "credits": answer.get("credits"),
            "generated_at": datetime.now(UTC).isoformat()}  # fmt: skip


@router.post("/cases/{case_id}/evidence/{capture_id}/translation/note", status_code=201)
async def save_translation(case_id: str, capture_id: str, body: SavedTranslation, request: Request,
                           ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Save a translation as a note marked as the AI's and tied to its document. Unchanged, it counts as grounded in
    that document; edited, every sentence must cite the case like any AI text."""
    case = await _case(request, ws, case_id)
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to change it")
    capture = next((c for c in await request.app.state.cases.captures(case_id) if c["id"] == capture_id), None)
    if capture is None:
        raise HTTPException(status_code=404, detail="No evidence with that id in this case")
    text = translation.body([p[:20000] for p in body.paragraphs])[:200_000]
    if not text:
        raise HTTPException(status_code=422, detail="The translation is empty")
    language = body.language.strip() or "another language"
    ai: dict[str, Any] = {"task": "translate", "model": body.model, "generated_at": body.generated_at,
                          "sources": {"D1": {"kind": "document", "id": capture_id, "title": capture["title"][:300]}},
                          "saved_by": ws.principal.name, "language": language, "to": body.to,
                          "body_sha256": translation.digest(text)}  # fmt: skip
    title = f"Translation of {capture['title'][:200]} from {language} into {body.to} (AI analyst)"
    item = await request.app.state.cases.add_item(case_id, by=ws.principal.name, kind="note", title=title[:300],
                                                  body=text, data={"ai": ai})  # fmt: skip
    await audit(request, ws.principal, "case.analyst_note", case_id,
                details={"item": item["id"], "task": "translate", "capture": capture_id, "to": body.to})  # fmt: skip
    return item
