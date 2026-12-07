"""Research tools used from a case: a web page's history, and where else an image appears.

* ``GET  /api/cases/{case_id}/page-history?url=``: every different version of a page in the
  Internet Archive (free). Any version can then be captured as evidence with the usual capture.
* ``GET  /api/image-search``: which reverse image searches are available here.
* ``POST /api/cases/{case_id}/image-search``: TinEye's matches for an image's address: the pages
  and sites where it appears, and when TinEye first saw it there (own key, or Argus credits).

Both go out through the case's network route, and both are recorded in the audit log.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Literal

import aiohttp
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.api.case_routes import _case
from argus.api.case_routes import _limit as capture_limit
from argus.api.deps import WorkspaceContext, audit, in_workspace
from argus.api.opsec_routes import route_for
from argus.evidence.capture import CaptureError, capture_url
from argus.intel import director_check, documents, page_history
from argus.intel.account_watch import client
from argus.security.auth import Role

router = APIRouter(prefix="/api", tags=["research"])
ANALYST = Depends(in_workspace(Role.ANALYST))


class ImageSearch(BaseModel):
    image_url: str = Field(min_length=8, max_length=2000)


def matches(data: dict[str, Any]) -> list[dict[str, Any]]:
    """TinEye's answer as a short list: each site and page an image appears on."""
    results = data.get("results") or {}
    rows = results.get("matches") if isinstance(results, dict) else results
    out = []
    for m in rows or []:
        backlinks = m.get("backlinks") or []
        first = min((b.get("crawl_date") for b in backlinks if b.get("crawl_date")), default=None)
        out.append({"domain": m.get("domain"), "image_url": m.get("image_url"), "score": m.get("score"),
                    "size": f"{m.get('width')} x {m.get('height')}" if m.get("width") and m.get("height") else None,
                    "first_seen": str(first)[:10] if first else None,
                    "pages": [{"url": b.get("backlink"), "crawled": str(b.get("crawl_date") or "")[:10] or None}
                              for b in backlinks[:5] if b.get("backlink")]})  # fmt: skip
    return out


@router.get("/cases/{case_id}/page-history")
async def page_history_lookup(case_id: str, request: Request, url: str = Query(min_length=4, max_length=2000),
                              ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Every different version of a web page that the Internet Archive holds, oldest first."""
    case = await _case(request, ws, case_id)
    settings = request.app.state.settings
    base = (settings.wayback_url or "").rstrip("/")
    if not base:
        raise HTTPException(status_code=409, detail="Page history is switched off on this server")
    try:
        target = page_history.clean_url(url)
    except page_history.HistoryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    route = route_for(settings, case, None)  # an anonymous case never asks directly
    endpoint, params = page_history.query(base, target)
    try:
        async with client(settings, route) as http, http.get(endpoint, params=params) as resp:
            if resp.status != 200:
                raise HTTPException(
                    status_code=502, detail=f"The Internet Archive answered {resp.status}: try again later"
                )
            text = await resp.text()
            rows = json.loads(text) if text.strip() else []  # no archived copies: an empty answer
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=502, detail="The Internet Archive could not be reached; try again later"
        ) from exc
    history = page_history.versions(rows if isinstance(rows, list) else [], base, target)
    await audit(request, ws.principal, "case.page_history", case_id,
                details={"url": target, "versions": len(history["versions"]), "route": route.name if route else "direct"})  # fmt: skip
    return history


@router.get("/image-search")
async def image_search_status(request: Request, ws: WorkspaceContext = ANALYST):
    """Which reverse image searches this installation can run itself (the rest open in the browser)."""
    return {"tineye": available("tineye")}


@router.post("/cases/{case_id}/image-search")
async def image_search(case_id: str, body: ImageSearch, request: Request, ws: WorkspaceContext = ANALYST):
    """Where else an image appears on the web, from TinEye (own key, or Argus credits)."""
    case = await _case(request, ws, case_id)
    if not available("tineye"):
        raise HTTPException(status_code=409, detail="Reverse image search needs a TinEye key or an Argus account")
    image = body.image_url.strip()
    if not image.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=422, detail="Give the image's web address (https://...)")
    route = route_for(request.app.state.settings, case, None)
    try:
        async with client(request.app.state.settings, route) as http:
            data = await lookup(http, "tineye", "search", {"image_url": image})
    except ConnectError as exc:
        raise HTTPException(
            status_code=exc.status if exc.status in (402, 409, 422, 429) else 502, detail=exc.detail
        ) from exc
    found = matches(data)
    stats = data.get("stats") or {}
    await audit(request, ws.principal, "case.image_search", case_id,
                details={"matches": len(found), "route": route.name if route else "direct"})  # fmt: skip
    return {"image_url": image, "matches": found, "total": stats.get("total_results", len(found))}


# ---------------------------------------------------------------------------- director on a date
class DirectorCheck(BaseModel):
    name: str = Field(min_length=3, max_length=120, description="The person's name, as on the register if known")
    company_number: str = Field(default="", max_length=10, description="Companies House number (or from the notice)")
    date: str = Field(default="", max_length=10, description="The date to check (YYYY-MM-DD), or from the notice")
    notice: str = Field(default="", max_length=300, description="A Find a Tender award notice: its id or address")
    basis: Literal["award", "signed", "published"] | None = Field(
        default=None, description="Which of the notice's dates to check (default: the award date, else signature)"
    )
    save: bool = Field(default=True, description="Keep the answer, with its sources, as a note in the case")


async def _notice(http: Any, wanted: str) -> dict[str, Any]:
    url = f"{director_check.FIND_A_TENDER}/api/1.0/ocdsReleasePackages/{wanted}"
    try:
        async with http.get(url, headers={"Accept": "application/json"}) as resp:
            if resp.status == 404:
                raise HTTPException(status_code=404, detail=f"Find a Tender has no notice {wanted}")
            if resp.status != 200:
                raise HTTPException(status_code=502, detail=f"Find a Tender answered {resp.status}: try again later")
            package = await resp.json(content_type=None)
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Find a Tender could not be reached; try again later") from exc
    facts = director_check.notice_facts(package if isinstance(package, dict) else {}, wanted)
    if not facts:
        raise HTTPException(status_code=404, detail=f"Find a Tender has no notice {wanted}")
    return facts


@router.post("/cases/{case_id}/checks/director")
async def check_director(case_id: str, body: DirectorCheck, request: Request, ws: WorkspaceContext = ANALYST):
    """Was this person a director of this company on this date (for example, when a contract was awarded)?
    From the Companies House register and, optionally, a Find a Tender award notice, with the sources and the
    checks that could overturn the answer."""
    case = await _case(request, ws, case_id)
    if body.save and case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to add to it")
    if not available("companies_house"):
        raise HTTPException(status_code=409, detail="The director check needs a Companies House key (owner console)")
    wanted = director_check.notice_id(body.notice) if body.notice.strip() else None
    if body.notice.strip() and not wanted:
        raise HTTPException(
            status_code=422, detail="Give the notice's id (like 012345-2026) or its Find a Tender address"
        )
    route = route_for(request.app.state.settings, case, None)
    try:
        async with client(request.app.state.settings, route) as http:
            notice = await _notice(http, wanted) if wanted else None
            number = body.company_number.strip().upper()
            if not number and notice:
                numbers = [s["company_number"] for s in notice["suppliers"] if s["company_number"]]
                if len(numbers) != 1:
                    raise HTTPException(
                        status_code=422, detail="The notice does not name one supplier's company number: give it"
                    )
                number = numbers[0]
            if not number:
                raise HTTPException(status_code=422, detail="Give the company number, or an award notice that names it")
            try:
                on, basis = director_check.date_in_question(body.date.strip() or None, notice, body.basis)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            company = await lookup(http, "companies_house", "company", {"number": number})
            if company.get("not_found"):
                raise HTTPException(status_code=404, detail=f"Companies House has no company {number}")
            number = str(company.get("company_number") or number)
            officers = await lookup(http, "companies_house", "officers_all", {"number": number})
            filings = await lookup(http, "companies_house", "filing_history", {"number": number})
    except ConnectError as exc:
        raise HTTPException(
            status_code=exc.status if exc.status in (402, 409, 422, 429) else 502, detail=exc.detail
        ) from exc
    items = [o for o in officers.get("items") or [] if isinstance(o, dict)]
    result = director_check.check(body.name.strip(), number, company, items,
                                  [f for f in filings.get("items") or [] if isinstance(f, dict)], on, basis, notice)  # fmt: skip
    if int(officers.get("total_results") or 0) > len(items):
        result["overturn"].insert(0, f"The company has {officers['total_results']} officers and only the first "
                                     f"{len(items)} were read: check the full list on Companies House.")  # fmt: skip
    if body.save:
        title, text = director_check.as_note(result)
        saved = await request.app.state.cases.add_item(
            case_id, by=ws.principal.name, kind="note", title=title, body=text,
            data={"check": "director", "verdict": result["verdict"], "question": result["question"],
                  "sources": result["sources"]},
        )  # fmt: skip
        result["item_id"] = saved["id"]
    await audit(request, ws.principal, "case.director_check", case_id,
                details={"company": number, "date": on, "basis": basis, "notice": wanted or "",
                         "verdict": result["verdict"], "route": route.name if route else "direct"})  # fmt: skip
    return result


# ---------------------------------------------------------------------------- reading a document
class DocumentRead(BaseModel):
    url: str = Field(default="", max_length=2048, description="A web page or PDF to preserve and read")
    capture_id: str = Field(
        default="", max_length=40, description="Or evidence already in the case (a capture or an upload)"
    )
    terms: list[str] = Field(default_factory=list, max_length=10, description="Names and identifiers to find")


class PassageSave(BaseModel):
    index: int = Field(ge=0, description="The passage's index, as returned when the document was read")
    quote: str = Field(min_length=3, max_length=2000, description="The quote, exactly as returned")
    note: str = Field(default="", max_length=1000)


async def _document(request: Request, ws: WorkspaceContext, case_id: str, capture_id: str) -> tuple[dict, Any]:
    found = await request.app.state.cases.capture(capture_id, workspace_id=ws.id, who=ws.principal.name)
    if found is None or found[0]["case_id"] != case_id:
        raise HTTPException(status_code=404, detail="Evidence not found in this case")
    capture = found[0]
    files = await request.app.state.cases.files(capture_id)
    url = capture.get("url") or (capture.get("manifest") or {}).get("final_url") or ""
    try:
        doc = await asyncio.to_thread(documents.read, files, url or f"evidence:{capture_id}")
    except documents.DocumentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return capture, doc


@router.post("/cases/{case_id}/documents/read")
async def read_document(case_id: str, body: DocumentRead, request: Request, ws: WorkspaceContext = ANALYST):
    """Read a web page or PDF: the passages that mention the terms, each with its page, section and paragraph
    and a link straight to it. A web address is preserved as evidence first, so every quote can be checked
    against the exact copy it came from."""
    case = await _case(request, ws, case_id)
    terms = [t.strip() for t in body.terms if len(t.strip()) >= 3][:10]
    if not terms:
        raise HTTPException(status_code=422, detail="Give at least one name or identifier to look for")
    capture_id = body.capture_id.strip()
    if not capture_id:
        if not body.url.strip():
            raise HTTPException(status_code=422, detail="Give the document's web address, or evidence in the case")
        if case["status"] != "open":
            raise HTTPException(status_code=409, detail="Reopen the case to add to it")
        route = route_for(request.app.state.settings, case, None)
        await capture_limit(ws)
        try:
            capture = await capture_url(body.url, request.app.state.settings, route)
        except CaptureError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        saved = await request.app.state.cases.add_capture(case_id, ws.id, capture, by=ws.principal.name,
                                                          note="Preserved to read it (Read a document)")  # fmt: skip
        capture_id = saved["id"]
    evidence, doc = await _document(request, ws, case_id, capture_id)
    found = documents.passages(doc, terms)
    await request.app.state.cases.log(capture_id, by=ws.principal.name, action="read",
                                      detail=f"searched for {len(terms)} term(s): {len(found)} passage(s)")  # fmt: skip
    await audit(request, ws.principal, "case.document_read", case_id,
                details={"capture": capture_id, "kind": doc.kind, "passages": len(found)})  # fmt: skip
    return {"capture": {"id": capture_id, "digest": evidence["digest"], "url": evidence.get("url"),
                        "captured_at": evidence.get("captured_at")},
            "document": documents.summary(doc), "terms": terms, "passages": found}  # fmt: skip


@router.post("/cases/{case_id}/documents/{capture_id}/passages", status_code=201)
async def keep_passage(case_id: str, capture_id: str, body: PassageSave, request: Request,
                       ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Keep a passage in the case as a cited quote, once it is checked against the preserved copy."""
    case = await _case(request, ws, case_id)
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to add to it")
    evidence, doc = await _document(request, ws, case_id, capture_id)
    passage = documents.verify(doc, body.index, body.quote)
    if passage is None:
        raise HTTPException(status_code=409, detail="That quote is not in the preserved copy of the document")
    label = doc.title or evidence.get("url") or "the document"
    text = (f"“{passage['quote']}”\n\n{label}, {passage['where']}.\nOpen at the passage: {passage['link']}\n"
            f"Preserved copy: evidence {capture_id} (SHA-256 digest {evidence['digest']}).")  # fmt: skip
    if doc.dates:
        text += "\nThe document's own dates: " + ", ".join(f"{k} {v}" for k, v in doc.dates.items()) + "."
    if body.note:
        text += f"\n\n{body.note}"
    item = await request.app.state.cases.add_item(
        case_id, by=ws.principal.name, kind="note", title=f"Passage: {label}, {passage['where']}"[:300],
        body=text[:5000],
        data={"passage": {**passage, "index": body.index, "capture_id": capture_id, "digest": evidence["digest"],
                          "url": evidence.get("url"), "title": doc.title, "kind": doc.kind, "dates": doc.dates}},
    )  # fmt: skip
    await request.app.state.cases.log(capture_id, by=ws.principal.name, action="quoted", detail=passage["where"])
    await audit(
        request, ws.principal, "case.passage_kept", case_id, details={"capture": capture_id, "item": item["id"]}
    )
    return item
