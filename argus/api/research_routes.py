"""Research tools used from a case: a web page's history, and where else an image appears.

* ``GET  /api/cases/{case_id}/page-history?url=``: every different version of a page in the
  Internet Archive (free). Any version can then be captured as evidence with the usual capture.
* ``GET  /api/image-search``: which reverse image searches are available here.
* ``POST /api/cases/{case_id}/image-search``: TinEye's matches for an image's address: the pages
  and sites where it appears, and when TinEye first saw it there (own key, or Argus credits).
* ``POST /api/cases/{case_id}/coverage``: who held a role in a period: what each source covers and answered,
  the accounts the results repeat, the gap, and where to look next (``argus/intel/coverage.py``).
* ``POST /api/cases/{case_id}/search/window``: what the web or the news said between two dates, and a
  site's pages archived in that window (``argus/intel/time_window.py``).

Both go out through the case's network route, and both are recorded in the audit log.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Literal

import aiohttp
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from argus.accounts import web_search
from argus.accounts.connect_client import SEARCH_ENGINES, available, lookup, own_key
from argus.accounts.connectors import ConnectError
from argus.api.case_routes import _case
from argus.api.case_routes import _limit as capture_limit
from argus.api.deps import WorkspaceContext, audit, in_workspace
from argus.api.opsec_routes import route_for
from argus.core.dates import dmy
from argus.evidence.capture import CaptureError, capture_url
from argus.intel import citations, coverage, director_check, documents, page_history, time_window
from argus.intel.account_watch import client
from argus.security.auth import Role
from argus.security.ratelimit import SlidingWindowLimiter

router = APIRouter(prefix="/api", tags=["research"])
ANALYST = Depends(in_workspace(Role.ANALYST))
VIEWER = Depends(in_workspace(Role.VIEWER))
logger = logging.getLogger("argus.citations")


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
    date: str = Field(
        default="", max_length=10, description="The date to check (DD/MM/YYYY, or YYYY-MM-DD), or from the notice"
    )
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
class CoverageQuestion(BaseModel):
    role: str = Field(min_length=2, max_length=60, description="The role, such as chair or director")
    organisation: str = Field(min_length=2, max_length=150, description="The organisation")
    when: str = Field(min_length=4, max_length=10, description="A year (2019) or a day (DD/MM/YYYY)")
    person: str = Field(default="", max_length=120, description="The person named so far, if any")
    site: str = Field(default="", max_length=300, description="The organisation's website, if any")


class DocumentRead(BaseModel):
    url: str = Field(default="", max_length=2048, description="A web page or PDF to preserve and read")
    capture_id: str = Field(
        default="", max_length=40, description="Or evidence already in the case (a capture or an upload)"
    )
    terms: list[str] = Field(default_factory=list, max_length=10, description="Names and identifiers to find")
    question: CoverageQuestion | None = Field(
        default=None, description="A coverage check's question: each passage is checked against it"
    )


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
    asked = None
    if body.question:
        try:
            asked = coverage.question(**body.question.model_dump())
        except coverage.QuestionError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    terms = [t.strip() for t in body.terms if len(t.strip()) >= 3][:10]
    if asked:
        terms = list(dict.fromkeys([*terms, *(t for t in (asked.person, asked.role) if len(t) >= 3)]))[:10]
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
    if asked:
        for p in found:
            p["answer"] = coverage.identifies(doc.segments[p["index"]].text, asked)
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
        text += "\nThe document's own dates: " + ", ".join(f"{k} {dmy(v)}" for k, v in doc.dates.items()) + "."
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


# ---------------------------------------------------------------------------- citation tracing
TRACE_DEPTH = 3  # steps back from the passage
TRACE_PER_STEP = 4  # sources checked at each step
TRACE_FETCHES = 10  # sources read in all
TRACES: set[asyncio.Task[None]] = set()  # traces in progress, kept referenced until done
_trace_limiter = SlidingWindowLimiter(limit=4, window=60, name="citation_trace")


class TraceRequest(BaseModel):
    capture_id: str = Field(min_length=3, max_length=40, description="The evidence the passage is in")
    index: int = Field(ge=0, description="The passage's index, as returned when the document was read")
    quote: str = Field(min_length=3, max_length=2000, description="The passage, exactly as returned")
    terms: list[str] = Field(default_factory=list, max_length=10, description="The names the claim is about")
    wait: bool = Field(default=False, description="Answer when the trace is finished (otherwise it runs on)")


class _SourceError(Exception):
    """A cited source could not be read; the message is safe to show."""


async def _from_archive(settings: Any, route: Any, url: str, why: str) -> tuple[Any, str]:
    """The latest copy the Internet Archive holds of a page that cannot be read now."""
    base = (settings.wayback_url or "").rstrip("/")
    if not base:
        raise _SourceError(f"{why}; page history is switched off, so no archived copy was looked for")
    try:
        target = page_history.clean_url(url)
        endpoint, params = page_history.query(base, target)
        async with client(settings, route) as http, http.get(endpoint, params=params) as resp:
            text = await resp.text() if resp.status == 200 else ""
        rows = json.loads(text) if text.strip() else []
    except (page_history.HistoryError, aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
        raise _SourceError(f"{why}; the Internet Archive could not be asked") from exc
    copies = [v for v in page_history.versions(rows if isinstance(rows, list) else [], base, target)["versions"]
              if v["status"] in (None, "200")]  # fmt: skip
    if not copies:
        raise _SourceError(f"{why}; the Internet Archive holds no copy")
    latest = copies[-1]
    try:
        return await capture_url(latest["raw_url"], settings, route), latest["date"]
    except CaptureError as exc:
        raise _SourceError(f"{why}; the archived copy could not be read either") from exc


async def _readable(url: str, settings: Any, route: Any) -> Any:
    capture = await capture_url(url, settings, route)
    status = int(capture.manifest.get("status") or 0)
    if status >= 400:
        raise CaptureError(f"it answered {status}")
    return capture


async def _source(app: Any, case: dict[str, Any], route: Any, url: str, by: str, workspace_id: str,
                  archive: str | None = None):  # fmt: skip
    """Preserve a cited source as evidence and read it. When it is gone: the archived copy the citing page
    linked to, else the latest copy the Internet Archive holds."""
    settings = app.state.settings
    archived = None
    try:
        capture = await _readable(url, settings, route)
    except CaptureError as exc:
        stamp = re.search(r"/web/(\d{8})", archive or "")
        try:
            if not stamp:
                raise
            capture = await _readable(archive or "", settings, route)
            archived = "-".join((stamp.group(1)[:4], stamp.group(1)[4:6], stamp.group(1)[6:8]))
        except CaptureError:
            capture, archived = await _from_archive(settings, route, url, str(exc))
    try:
        doc = await asyncio.to_thread(documents.read, capture.files, url)
    except documents.DocumentError as exc:
        raise _SourceError(str(exc)) from exc
    note = "Cited source, preserved by citation tracing" + (
        f" (Internet Archive copy of {dmy(archived, time=True)})" if archived else ""
    )
    saved = await app.state.cases.add_capture(case["id"], workspace_id, capture, by=by, note=note)
    return saved, doc, archived


async def _trace(app: Any, case: dict[str, Any], item_id: str, by: str, workspace_id: str, trace: dict[str, Any],
                 start: documents.Document, cited: list[dict[str, str]]) -> None:  # fmt: skip
    route = route_for(app.state.settings, case, None)
    steps: list[dict[str, Any]] = []
    seen = {citations._base(start.url)}
    fetched = 0
    frontier = cited
    try:
        for depth in range(1, TRACE_DEPTH + 1):
            checked: list[dict[str, Any]] = []
            read: dict[str, documents.Document] = {}
            for cite in frontier:
                if len(checked) >= TRACE_PER_STEP or fetched >= TRACE_FETCHES:
                    break
                key = citations._base(cite["url"])
                if key in seen:
                    continue
                seen.add(key)
                fetched += 1
                entry: dict[str, Any] = {"url": cite["url"], "via": cite["via"], "text": cite["text"][:300],
                                         "original": citations.is_original(cite["url"])}  # fmt: skip
                try:
                    saved, doc, archived = await _source(
                        app, case, route, cite["url"], by, workspace_id, cite.get("archive")
                    )
                except (_SourceError, CaptureError) as exc:
                    entry["detail"] = str(exc)
                    checked.append(entry)
                    continue
                read[cite["url"]] = doc
                entry.update(capture_id=saved["id"], digest=saved["digest"], title=doc.title, archived=archived,
                             support=citations.support(doc, trace["facts"]))  # fmt: skip
                checked.append(entry)
            if not checked:
                break
            steps.append({"depth": depth, "checked": checked})
            follow = citations.best(checked)
            if follow is None or follow.get("original") or not follow["support"].get("passage"):
                break
            frontier = citations.citations(read[follow["url"]], follow["support"]["passage"]["index"])
            if not frontier:
                break
        code, text = citations.verdict(steps, len(cited))
        trace.update(status="done", steps=steps, verdict=code, verdict_text=text, sources_read=fetched)
    except Exception:  # an unexpected failure: the case note says so instead of staying "running"
        logger.exception("Citation trace %s failed", item_id)
        trace.update(status="failed", steps=steps, verdict="failed",
                     verdict_text="The trace stopped with an error; the sources read so far are listed.")  # fmt: skip
    trace["finished_at"] = datetime.now(timezone.utc).isoformat()
    title, body = citations.as_note(trace)
    await app.state.cases.update_item(item_id, case["id"], title=title, body=body, data={"trace": trace})


@router.post("/cases/{case_id}/citations/trace", status_code=202)
async def trace_citations(case_id: str, body: TraceRequest, request: Request, ws: WorkspaceContext = ANALYST):
    """Follow a passage's citations back towards the original record: each cited source is preserved, read and
    checked for the passage's names, dates and numbers, up to three steps back. The answer is a case note."""
    case = await _case(request, ws, case_id)
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to add to it")
    route_for(request.app.state.settings, case, None)  # 409 now if the case's route would refuse it later
    if not await _trace_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many traces at once; try again in a minute")
    evidence, doc = await _document(request, ws, case_id, body.capture_id)
    passage = documents.verify(doc, body.index, body.quote)
    if passage is None:
        raise HTTPException(status_code=409, detail="That quote is not in the preserved copy of the document")
    terms = [t.strip() for t in body.terms if len(t.strip()) >= 3][:10]
    claim_facts = citations.facts(body.quote, terms)
    cited = citations.citations(doc, body.index)
    trace = {
        "status": "running", "started_at": datetime.now(timezone.utc).isoformat(), "facts": claim_facts,
        "cited": cited, "steps": [], "verdict": None, "verdict_text": "Tracing…",
        "claim": {"quote": body.quote, "where": passage["where"], "link": passage["link"], "title": doc.title,
                  "url": evidence.get("url"), "capture_id": body.capture_id, "digest": evidence["digest"]},
    }  # fmt: skip
    item = await request.app.state.cases.add_item(
        case_id, by=ws.principal.name, kind="note", title="Citation trace (running)",
        body=f"Following the citations of “{body.quote[:300]}”…", data={"trace": trace},
    )  # fmt: skip
    await audit(request, ws.principal, "case.citation_trace", case_id,
                details={"capture": body.capture_id, "item": item["id"], "cited": len(cited), "facts": len(claim_facts)})  # fmt: skip
    work = _trace(request.app, case, item["id"], ws.principal.name, ws.id, trace, doc, cited)
    if body.wait:
        await work
    else:
        task = asyncio.create_task(work, name=f"trace-{item['id']}")
        TRACES.add(task)
        task.add_done_callback(TRACES.discard)
    return await request.app.state.cases.get_item(item["id"], case_id)


@router.get("/cases/{case_id}/citations/{item_id}")
async def get_trace(case_id: str, item_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """A citation trace (running or finished)."""
    await _case(request, ws, case_id)
    item = await request.app.state.cases.get_item(item_id, case_id)
    if item is None or "trace" not in (item.get("data") or {}):
        raise HTTPException(status_code=404, detail="Trace not found")
    return item


# ---------------------------------------------------------------------------- a time-window search
_window_limiter = SlidingWindowLimiter(limit=10, window=60, name="window_search")


class WindowSearch(BaseModel):
    query: str = Field(default="", max_length=300, description="What to search for (a name in quotes, words, site:)")
    since: str = Field(min_length=8, max_length=10, description="From (DD/MM/YYYY, or YYYY-MM-DD)")
    until: str = Field(default="", max_length=10, description="To (DD/MM/YYYY, or YYYY-MM-DD); today when empty")
    news: bool = Field(default=False, description="Search news rather than the whole web")
    site: str = Field(default="", max_length=300, description="Also list a site's pages archived in the window")
    save: bool = Field(default=False, description="Keep the results as a note in the case")


async def _archived(settings: Any, route: Any, where: str, start: Any, end: Any) -> list[dict[str, Any]]:
    base = (settings.wayback_url or "").rstrip("/")
    endpoint, params = time_window.archive_query(base, where, start, end)
    try:
        async with client(settings, route) as http, http.get(endpoint, params=params) as resp:
            if resp.status != 200:
                raise HTTPException(
                    status_code=502, detail=f"The Internet Archive answered {resp.status}: try again later"
                )
            text = await resp.text()
            rows = json.loads(text) if text.strip() else []
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=502, detail="The Internet Archive could not be reached; try again later"
        ) from exc
    return time_window.archived(rows if isinstance(rows, list) else [], base)


@router.post("/cases/{case_id}/search/window")
async def window_search(case_id: str, body: WindowSearch, request: Request, ws: WorkspaceContext = ANALYST):
    """What the web (or the news) said between two dates: every engine that can limit its results to dates,
    each result dated again and marked inside, outside or undated; and, for a site, its pages the Internet
    Archive copied in the window."""
    case = await _case(request, ws, case_id)
    settings = request.app.state.settings
    query, where = body.query.strip(), body.site.strip()
    if body.save and case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to add to it")
    if not query and not where:
        raise HTTPException(status_code=422, detail="Give something to search for, or a site")
    today = datetime.now(timezone.utc).date()
    try:
        start, end = time_window.window(body.since, body.until, today)
        where = time_window.site(where) if where else ""
    except page_history.HistoryError as exc:
        raise HTTPException(status_code=422, detail=f"Site: {exc}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if query and not available("web_search"):
        raise HTTPException(status_code=409, detail="The time-window search needs a Brave, Serper or SerpApi key (owner console → Data sources)")  # fmt: skip
    if where and not settings.wayback_url:
        raise HTTPException(status_code=409, detail="Page history is switched off on this server: no archived pages")
    route = route_for(settings, case, None)
    if not await _window_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many searches at once; try again in a minute")
    result: dict[str, Any] = {"query": query, "since": start.isoformat(), "until": end.isoformat(), "news": body.news,
                              "engines": {}, "skipped": {}, "errors": {}, "results": [],
                              "counts": {"inside": 0, "undated": 0, "outside": 0}, "archive": None}  # fmt: skip
    if query:
        keys = {p: own_key(p) for p in SEARCH_ENGINES}
        try:
            async with client(settings, route) as http:
                found = await web_search.window(http, query, keys, start, end, news=body.news,
                                                serpapi_engines=settings.serpapi_engines)  # fmt: skip
        except ConnectError as exc:
            raise HTTPException(
                status_code=exc.status if exc.status in (402, 409, 422, 429) else 502, detail=exc.detail
            ) from exc
        results = time_window.dated((found.get("web") or {}).get("results") or [], start, end, today)
        result.update(engines=found.get("engines") or {}, skipped=found.get("skipped") or {},
                      errors=found.get("errors") or {}, results=results, counts=time_window.counts(results))  # fmt: skip
    if where:
        result["archive"] = {"site": where, "pages": await _archived(settings, route, where, start, end)}
    if body.save:
        title, text = time_window.as_note(result)
        saved = await request.app.state.cases.add_item(
            case_id, by=ws.principal.name, kind="note", title=title, body=text,
            data={"window_search": {k: result[k] for k in ("query", "since", "until", "news", "counts")}
                  | {"site": where or None, "results": len(result["results"])}},
        )  # fmt: skip
        result["item_id"] = saved["id"]
    await audit(request, ws.principal, "case.window_search", case_id,
                details={"since": result["since"], "until": result["until"], "news": body.news, "site": where,
                         "results": len(result["results"]), "route": route.name if route else "direct"})  # fmt: skip
    return result


# ---------------------------------------------------------------- coverage
_coverage_limiter = SlidingWindowLimiter(limit=6, window=60, name="coverage")


class CoverageCheck(CoverageQuestion):
    save: bool = Field(default=True, description="Keep the check as a note in the case")


async def _cdx(settings: Any, route: Any, endpoint: str, params: list[tuple[str, str]]) -> list[list[str]]:
    async with client(settings, route) as http, http.get(endpoint, params=params) as resp:
        if resp.status != 200:
            raise ConnectError(502, f"the Internet Archive answered {resp.status}")
        text = await resp.text()
    rows = json.loads(text) if text.strip() else []
    return rows if isinstance(rows, list) else []


@router.post("/cases/{case_id}/coverage")
async def coverage_check(case_id: str, body: CoverageCheck, request: Request, ws: WorkspaceContext = ANALYST):
    """Who held a role at an organisation in a period: what each source covers and whether it answered, the
    accounts the results repeat, the gap the sources leave, and where to look next."""
    case = await _case(request, ws, case_id)
    settings = request.app.state.settings
    today = datetime.now(timezone.utc).date()
    try:
        q = coverage.question(body.role, body.organisation, body.when, body.person, body.site, today)
    except coverage.QuestionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.save and case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to add to it")
    keys = {p: own_key(p) for p in SEARCH_ENGINES}
    searching = available("web_search")
    if not searching and not (q.site and settings.wayback_url):
        raise HTTPException(status_code=409, detail="A coverage check needs a Brave, Serper or SerpApi key (owner console → Data sources), or the organisation's site")  # fmt: skip
    if not await _coverage_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many checks at once; try again in a minute")
    route = route_for(settings, case, None)
    asks = coverage.queries(q)
    engines = settings.serpapi_engines

    async def search(kind: str) -> tuple[dict[str, Any] | None, str, dict[str, str]]:
        if not searching:
            return None, "", {}
        try:
            async with client(settings, route) as http:
                if kind == "current":
                    return await web_search.search(http, asks["current"], keys, engines), "", {}
                if kind == "news":
                    return await web_search.news(http, asks["news"], keys), "", {}
                found = await web_search.window(http, asks["period"], keys, q.start, q.end, serpapi_engines=engines)
                return found, "", found.get("skipped") or {}
        except ConnectError as exc:
            return None, exc.detail, {}

    async def archived() -> dict[str, Any] | str | None:
        if not q.site or not settings.wayback_url:
            return None
        base = settings.wayback_url.rstrip("/")
        calls = coverage.archive_queries(base, q)
        try:
            first, period = await asyncio.gather(*(_cdx(settings, route, *calls[k]) for k in ("first", "period")))
        except (ConnectError, aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError):
            return "the Internet Archive could not be reached"
        return coverage.archive(first, period, base, q)

    (current, news, period), held = await asyncio.gather(
        asyncio.gather(search("current"), search("news"), search("period")), archived()
    )
    sources: list[dict[str, Any]] = []
    found: dict[str, list[dict[str, Any]]] = {}
    for kind, (answer, error, skipped) in (("current", current), ("news", news), ("period", period)):
        missing = coverage.not_asked(keys, engines, news=kind == "news") if searching else {
            "web search": "no Brave, Serper or SerpApi key"}  # fmt: skip
        sources += coverage.answered(kind, answer, error, skipped, missing)
        found[kind] = ((answer or {}).get("web") or {}).get("results") or []
    if isinstance(held, str):
        sources.append(coverage.source("internet archive", "archive", "failed", held))
        held = None
    elif held is not None:
        sources.append(coverage.source("internet archive", "archive", "answered" if held["pages"] else "no_results",
                                       f"{held['pages']} page(s) copied in {q.period}", held["pages"]))  # fmt: skip
    else:
        sources.append(coverage.source("internet archive", "archive", "not_asked",
                                       "no site given" if not q.site else "page history is switched off on this server"))  # fmt: skip
    result = coverage.assess(q, found, sources, held, today)
    if body.save:
        title, text = coverage.as_note(result)
        saved = await request.app.state.cases.add_item(
            case_id, by=ws.principal.name, kind="note", title=title, body=text,
            data={"coverage": {**result["question"], "gap": result["gap"], "findings": result["findings"],
                               "accounts": len(result["accounts"]), "results": len(result["results"]),
                               "sources": [{k: s[k] for k in ("name", "search", "status", "results", "years")}
                                           for s in result["sources"]]}},
        )  # fmt: skip
        result["item_id"] = saved["id"]
    await audit(request, ws.principal, "case.coverage", case_id,
                details={"role": q.role, "period": q.period, "site": q.site, "results": len(result["results"]),
                         "gap": bool(result["gap"]), "route": route.name if route else "direct"})  # fmt: skip
    return result
