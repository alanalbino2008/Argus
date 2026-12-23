"""Known details: a person in a case, everything known about them, one run from all of it, and review.

* ``POST /api/cases/{case}/subjects`` adds a person with what is known (names, usernames, emails,
  phones, profile links, websites, town, employer, year of birth);
* ``POST .../subjects/{id}/photo`` adds a known photo: only its fingerprint is kept, to recognise the
  same picture on a profile; the image itself is not stored;
* ``POST .../subjects/{id}/run`` searches from every known detail not searched before, follows the
  candidates that match very well, and scores everything found against what is known;
* ``POST .../candidates/{cid}/confirm`` and ``.../reject`` record the investigator's judgement.

Runs use the case's route, are passive-only in an anonymous case, count against the workspace's
quotas, and are audited scan by scan like playbooks. See :mod:`argus.intel.subjects`.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from argus.accounts import web_search
from argus.accounts.connect_client import SEARCH_ENGINES, available, own_key
from argus.api import review_alerts
from argus.api.case_routes import _basis, _case, _check_basis
from argus.api.deps import WorkspaceContext, ai_gate, audit, in_workspace, require_approval
from argus.api.opsec_routes import route_for
from argus.api.playbook_routes import RUNS, ScanFn, _available
from argus.core.models import EntityType, ScanConfig
from argus.evidence.capture import CaptureError, capture_upload, capture_url
from argus.intel import gazetteer
from argus.intel import review as R
from argus.intel import subjects as S
from argus.intel.avatars import fingerprint
from argus.security.auth import Principal, Role
from argus.security.network import validate_scan_target
from argus.security.quotas import QuotaExceeded
from argus.security.ratelimit import SlidingWindowLimiter
from argus.storage.db import CaseItemRow, CaseRow, SubjectRow

logger = logging.getLogger("argus.subjects")
router = APIRouter(prefix="/api", tags=["subjects"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))
MAX_SEARCHES = 40
MAX_LIKELY_CAPTURES = 10  # per run, however many details and follow-ups there are
MAX_PHOTO = 5 * 1024 * 1024
WATCH_DAYS = 7


class Known(BaseModel):
    names: list[str] = Field(default_factory=list, description="Full names, and other names they use")
    usernames: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list, description="With the country code")
    profiles: list[str] = Field(default_factory=list, description="Links to their accounts")
    websites: list[str] = Field(default_factory=list)
    wallets: list[str] = Field(default_factory=list, description="Cryptocurrency addresses (checksums verified)")
    city: str = Field(default="", max_length=200)
    employer: str = Field(default="", max_length=200)
    birth_year: int | None = Field(default=None, description="Only used to rule matches out")
    utc_offset: str | None = Field(default=None, max_length=6, description="Their usual time zone, e.g. +01:00")
    people_data_basis: str | None = Field(
        default=None,
        max_length=40,
        description="The lawful basis for commercial people data (fraud, legal_claim, due_diligence, debt_recovery, "
        "safeguarding, consent); without one it is not used",
    )
    schools: list[str] = Field(default_factory=list, description="Schools and universities (used for scoring only)")
    past_employers: list[str] = Field(default_factory=list, description="Past employers (used for scoring only)")


class SubjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=300, description="How the person is referred to in the case")
    known: Known = Field(default_factory=Known)
    confirmed: bool = Field(description="Confirms there is a legitimate purpose for researching this person")


class SubjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=300)
    known: Known | None = None


class RunRequest(BaseModel):
    confirmed: bool = Field(description="Confirms there is a legitimate purpose for researching this person")
    rounds: int = Field(default=2, ge=1, le=3, description="How far to follow what is found (1: known details only)")
    fresh: bool = Field(default=False, description="Search again from details already searched")


class Decision(BaseModel):
    search: bool = Field(default=False, description="Confirming: search from it straight away")
    capture: bool = Field(default=True, description="Confirming: preserve the account's page as evidence now")
    note: str = Field(default="", max_length=500)


class WatchRequest(BaseModel):
    on: bool


def _clean(known: dict[str, Any], keep_photo: str | None = None) -> dict[str, Any]:
    try:
        cleaned = S.clean_known({**known, "photo_hash": keep_photo})
    except S.KnownDetailsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return cleaned


async def _subject(request: Request, ws: WorkspaceContext, case_id: str, subject_id: str) -> tuple[dict, dict]:
    case = await _case(request, ws, case_id)
    subject = await request.app.state.subjects.get(subject_id, case_id)
    if subject is None:
        raise HTTPException(status_code=404, detail="Person not found in this case")
    from argus.intel import calibration

    calibration.use(ws.id)  # 1.226.0: what this request scores (a finding's challenge) uses the workspace's
    return case, subject


def _open(case: dict[str, Any]) -> None:
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to change it")


@router.get("/cases/{case_id}/subjects")
async def list_subjects(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    await _case(request, ws, case_id)
    return await request.app.state.subjects.for_case(case_id)


@router.post("/cases/{case_id}/subjects", status_code=201)
async def create_subject(case_id: str, body: SubjectCreate, request: Request, ws: WorkspaceContext = ANALYST):
    """Add a person to research, with everything already known about them."""
    case = await _case(request, ws, case_id)
    _open(case)
    if not body.confirmed:
        raise HTTPException(status_code=422, detail="Confirm there is a legitimate purpose for researching this person")
    await _basis(request, ws, case, for_people=True)
    known = _clean(body.known.model_dump())
    subject = await request.app.state.subjects.create(workspace_id=ws.id, case_id=case_id, name=body.name.strip(),
                                                      known=known, by=ws.principal.name)  # fmt: skip
    if known.get("city"):
        await _place_item(request.app, case_id, subject, known["city"], "known town", ws.principal.name)
    await audit(request, ws.principal, "subject.create", subject["id"],
                details={"case": case_id, "known": {k: len(v) for k, v in known.items() if isinstance(v, list)},
                         "purpose": case["purpose"], "people_data_basis": known.get("people_data_basis")})  # fmt: skip
    return subject


@router.get("/cases/{case_id}/subjects/{subject_id}")
async def get_subject(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    subject = (await _subject(request, ws, case_id, subject_id))[1]
    await audit(request, ws.principal, "subject.view", subject_id, details={"case": case_id})
    return subject


@router.put("/cases/{case_id}/subjects/{subject_id}")
async def update_subject(case_id: str, subject_id: str, body: SubjectUpdate, request: Request,
                         ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Change the name or the known details; open candidates are scored again against them."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)
    known = None
    if body.known is not None:  # the form has no field for learned profile pictures: they are kept
        known = _clean({**body.known.model_dump(), "photo_urls": subject["known"].get("photo_urls") or []},
                       subject["known"].get("photo_hash"))  # fmt: skip

    def apply(row: SubjectRow, data: dict[str, Any]) -> None:
        if body.name is not None:
            row.name = body.name.strip()
        if known is not None:
            data["known"] = known
            names = {S.norm_username(u) for u in known.get("usernames") or []}
            if data.get("guessed_usernames"):  # a guess removed (or no longer known) is forgotten
                data["guessed_usernames"] = [u for u in data["guessed_usernames"] if u in names]
            _settle(data)

    updated, _ = await request.app.state.subjects.change(subject_id, apply)
    details: dict[str, Any] = {"case": case_id}
    if known is not None and known.get("people_data_basis") != subject["known"].get("people_data_basis"):
        details["people_data_basis"] = known.get("people_data_basis")  # who recorded which basis, and when
    await audit(request, ws.principal, "subject.update", subject_id, details=details)
    return updated


def _settle(data: dict[str, Any]) -> None:
    """After the known details change: candidates now known are confirmed, the rest scored again."""
    keys = S.known_keys(data["known"])
    for cand in data["candidates"].values():
        if cand.get("status") == "open" and cand["key"] in keys:
            cand["status"] = "confirmed"
            cand["confirmed_from_known"] = True
        elif cand.get("confirmed_from_known") and cand["key"] not in keys:
            cand.pop("confirmed_from_known")
            cand["status"] = "open"
    S.rescore(data["candidates"], data["known"])
    S.prune_learned(data)


@router.delete("/cases/{case_id}/subjects/{subject_id}", status_code=204)
async def delete_subject(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if subject["status"] == "running":
        raise HTTPException(status_code=409, detail="Stop the search first")
    await request.app.state.subjects.delete(subject_id)
    await audit(request, ws.principal, "subject.delete", subject_id, details={"case": case_id})


# ---------------------------------------------------------------------------- their own data exports
_export_limiter = SlidingWindowLimiter(limit=6, window=300, name="subject_export")
WHOSE = {"own": "the analyst's own account", "consent": "given by the account's owner, with their consent"}


@router.post("/cases/{case_id}/subjects/{subject_id}/exports", status_code=201)
async def import_export(case_id: str, subject_id: str, request: Request, file: UploadFile = File(...),
                        whose: str = Form(..., max_length=10), consent: str = Form("", max_length=500),
                        ws: WorkspaceContext = ANALYST):  # fmt: skip
    """The person's own data export (Google Takeout, or the download of their Facebook, Instagram, LinkedIn, X,
    TikTok or Snapchat account): what the account holds about its owner becomes suggestions to accept, each with
    the file it came from. Only for your own account, or one whose owner gave you the export."""
    from argus.intel import exports as E

    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if whose not in WHOSE:
        raise HTTPException(
            status_code=422, detail="Say whose export it is: your own, or given with the owner's consent"
        )
    if whose == "consent" and len(consent.strip()) < 10:
        raise HTTPException(status_code=422, detail="Say how the owner consented (at least 10 characters)")
    if not await _export_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many exports at once; try again in a few minutes")
    raw = await file.read(E.MAX_UPLOAD + 1)
    try:
        found = await asyncio.to_thread(E.read, raw, file.filename or "")
    except E.ExportError as exc:
        raise HTTPException(status_code=422 if len(raw) <= E.MAX_UPLOAD else 413, detail=str(exc)) from exc
    export_id = "ex_" + found["sha256"][:12]
    record = {
        "id": export_id, **{k: v for k, v in found.items() if k not in ("found", "files_read")},
        "files_read": len(found["files_read"]), "files": found["files_read"][:60], "details": len(found["found"]),
        "whose": whose, "consent": consent.strip()[:500], "by": ws.principal.name, "at": _now(),
    }  # fmt: skip

    def apply(row: SubjectRow, d: dict[str, Any]) -> int:
        if any(x.get("id") == export_id for x in d.get("exports") or []):
            raise HTTPException(status_code=409, detail="This export was already imported")
        known = d.get("known") or {}
        dismissed = set(d.get("dismissed_suggestions") or [])
        pending = {x["id"] for x in d.get("suggestions") or []}
        new: list[dict[str, Any]] = []
        for item in found["found"]:
            if item["field"] == "employer" and known.get("employer"):
                item = {**item, "field": "past_employers", "note": "a job on the account (another employer is known)"}
            if S._known_has(known, item["field"], item["value"]) or not S._usable(item["field"], item["value"]):
                continue
            sug = E.suggestion(export_id, item)
            if sug["id"] not in dismissed and sug["id"] not in pending and all(
                    (x["field"], x["value"].casefold()) != (sug["field"], sug["value"].casefold()) for x in new):  # fmt: skip
                new.append(sug)
        record["suggested"] = len(new)
        d["exports"] = [*(d.get("exports") or []), record][-20:]
        d["suggestions"] = [*(d.get("suggestions") or []), *new][-S.MAX_SUGGESTIONS :]
        return len(new)

    subject, suggested = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.export_import", subject_id,
                details={"case": case_id, "export": export_id, "platforms": found["platforms"], "sha256": found["sha256"],
                         "whose": whose, "details": len(found["found"]), "suggested": suggested,
                         "files_read": len(found["files_read"])})  # fmt: skip
    return {"export": record, "suggested": suggested, "subject": subject}


@router.delete("/cases/{case_id}/subjects/{subject_id}/exports/{export_id}")
async def remove_export(case_id: str, subject_id: str, export_id: str, request: Request,
                        ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Forget an export: its record, and its suggestions not yet accepted. Details already accepted stay known
    (remove them from the known details if they shouldn't)."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, d: dict[str, Any]) -> bool:
        before = len(d.get("exports") or [])
        d["exports"] = [x for x in d.get("exports") or [] if x.get("id") != export_id]
        d["suggestions"] = [x for x in d.get("suggestions") or [] if x.get("export") != export_id]
        return len(d["exports"]) < before

    subject, ok = await request.app.state.subjects.change(subject_id, apply)
    if not ok:
        raise HTTPException(status_code=404, detail="Export not found")
    await audit(
        request, ws.principal, "subject.export_remove", subject_id, details={"case": case_id, "export": export_id}
    )
    return subject


_evidence_limiter = SlidingWindowLimiter(limit=20, window=300, name="subject_client_evidence")
EVIDENCE_MEDIA = {"email": "message/rfc822", "whatsapp": "text/plain", "telegram": "application/json",
                  "messenger": "application/json", "image": "application/octet-stream",
                  "document": "application/octet-stream"}  # fmt: skip


@router.post("/cases/{case_id}/subjects/{subject_id}/evidence", status_code=201)
async def add_client_evidence(case_id: str, subject_id: str, request: Request, file: UploadFile = File(...),
                              source: str = Form(..., max_length=500), other: str = Form("", max_length=120),
                              ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Evidence the client holds: an email the person sent (.eml), the export of a chat with them (WhatsApp,
    Telegram, Instagram or Messenger), or a file they sent (photo, PDF, Office document). The file is kept in the
    case as evidence; what it says about the person becomes suggestions, and the rest (IP addresses, the mail
    program, time zone, wallets, payment details, GPS, when they write) is listed. For a chat, ``other`` is the
    person's name as the chat shows it; without it, the participants are returned to choose from."""
    from argus.intel import client_evidence as CE

    case, person = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if len(source.strip()) < 10:
        raise HTTPException(status_code=422, detail="Say where the file comes from and how you were given it "
                                                    "(at least 10 characters)")  # fmt: skip
    limit = min(request.app.state.settings.evidence_max_upload_mb, 50) * 1024 * 1024
    raw = await file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(status_code=413, detail=f"Files up to {limit // (1024 * 1024)} MB can be added")
    if not raw:
        raise HTTPException(status_code=422, detail="The file is empty")
    try:
        found = await asyncio.to_thread(CE.read, raw, file.filename or "", other)
    except CE.EvidenceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "needs_participant" in found:
        return JSONResponse(status_code=200, content={"needs_participant": found["needs_participant"]})
    digest = hashlib.sha256(raw).hexdigest()
    record_id = "ev_" + digest[:12]
    data = await request.app.state.subjects.data(subject_id) or {}
    if any(x.get("id") == record_id for x in data.get("client_evidence") or []):
        raise HTTPException(status_code=409, detail="This file was already added")
    if not await _evidence_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many files at once; try again in a few minutes")
    note = f"Client evidence ({found['label']}) about {person['name']}: {source.strip()[:300]}"
    capture = await capture_upload(file.filename or f"evidence.{found['kind']}",
                                   EVIDENCE_MEDIA.get(found["kind"], "application/octet-stream"), raw,
                                   request.app.state.settings, note=note)  # fmt: skip
    saved = await request.app.state.cases.add_capture(case_id, ws.id, capture, by=ws.principal.name, note=note)
    record = {"id": record_id, "kind": found["kind"], "label": found["label"],
              "filename": capture.manifest["original_filename"], "size": len(raw), "sha256": digest,
              "capture": saved["id"], "source": source.strip()[:500], "other": found.get("facts", {}).get("other", ""),
              "facts": found["facts"], "indicators": found["indicators"], "warnings": found["warnings"],
              "details": len(found["found"]), "by": ws.principal.name, "at": _now()}  # fmt: skip

    def apply(row: SubjectRow, d: dict[str, Any]) -> int:
        if any(x.get("id") == record_id for x in d.get("client_evidence") or []):
            raise HTTPException(status_code=409, detail="This file was already added")
        known = d.get("known") or {}
        dismissed = set(d.get("dismissed_suggestions") or [])
        pending = {x["id"] for x in d.get("suggestions") or []}
        new: list[dict[str, Any]] = []
        for item in found["found"]:
            if item["field"] == "employer" and known.get("employer"):
                item = {**item, "field": "past_employers"}
            if S._known_has(known, item["field"], item["value"]) or not S._usable(item["field"], item["value"]):
                continue
            sug = CE.suggestion(record_id, item)
            if sug["id"] not in dismissed and sug["id"] not in pending and all(
                    (x["field"], x["value"].casefold()) != (sug["field"], sug["value"].casefold()) for x in new):  # fmt: skip
                new.append(sug)
        record["suggested"] = len(new)
        d["client_evidence"] = [*(d.get("client_evidence") or []), record][-50:]
        d["suggestions"] = [*(d.get("suggestions") or []), *new][-S.MAX_SUGGESTIONS :]
        return len(new)

    subject, suggested = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.client_evidence", subject_id,
                details={"case": case_id, "evidence": record_id, "kind": found["kind"], "sha256": digest,
                         "capture": saved["id"], "details": len(found["found"]),
                         "indicators": len(found["indicators"]), "suggested": suggested})  # fmt: skip
    return {"evidence": record, "suggested": suggested, "subject": subject}


@router.delete("/cases/{case_id}/subjects/{subject_id}/evidence/{evidence_id}")
async def remove_client_evidence(case_id: str, subject_id: str, evidence_id: str, request: Request,
                                 ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Stop using a file: its record and its suggestions not yet accepted. The file stays in the case's evidence,
    which is never deleted."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, d: dict[str, Any]) -> bool:
        before = len(d.get("client_evidence") or [])
        d["client_evidence"] = [x for x in d.get("client_evidence") or [] if x.get("id") != evidence_id]
        d["suggestions"] = [x for x in d.get("suggestions") or [] if x.get("evidence") != evidence_id]
        return len(d["client_evidence"]) < before

    subject, ok = await request.app.state.subjects.change(subject_id, apply)
    if not ok:
        raise HTTPException(status_code=404, detail="File not found")
    await audit(request, ws.principal, "subject.client_evidence_remove", subject_id,
                details={"case": case_id, "evidence": evidence_id})  # fmt: skip
    return subject


@router.get("/cases/{case_id}/subjects/{subject_id}/wallets")
async def subject_wallets(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """What the wallet sources found for each known wallet address (searched with the person's other details)."""
    await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    facts = data.get("wallet_facts") or {}
    known = (data.get("known") or {}).get("wallets") or []
    return {"wallets": [facts.get(w) or {"address": w, "found": None} for w in known],
            "available": sorted(m for m in S.SEARCHES["wallet"]["modules"] if m in _available())}  # fmt: skip


def _guessed(data: dict[str, Any]) -> set[str]:
    """Known usernames that were accepted from a guess (searched, but what they find is graded possible)."""
    return {str(u) for u in data.get("guessed_usernames") or []}


@router.post("/cases/{case_id}/subjects/{subject_id}/usernames/guess")
async def guess_usernames(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """Offer the usernames the person probably uses and that are not searched yet, as suggestions: handles shared
    by accounts found but not confirmed, the name of their website, and handles built from a name and the year of
    birth. Nothing is searched until a suggestion is accepted."""
    from argus.intel import likely_usernames as LU

    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, d: dict[str, Any]) -> list[dict[str, Any]]:
        dismissed = set(d.get("dismissed_suggestions") or [])
        pending = {x["id"] for x in d.get("suggestions") or []}
        pending_values = {x["value"].casefold() for x in d.get("suggestions") or [] if x.get("field") == "usernames"}
        new = [sug for sug in map(LU.suggestion, LU.guesses(d)) if sug["id"] not in dismissed
               and sug["id"] not in pending and sug["value"].casefold() not in pending_values
               and S._usable("usernames", sug["value"])]  # fmt: skip
        d["suggestions"] = [*(d.get("suggestions") or []), *new][-S.MAX_SUGGESTIONS :]
        return new

    subject, new = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.guess_usernames", subject_id,
                details={"case": case_id, "suggested": len(new)})  # fmt: skip
    return {**(subject or {}), "usernames_guessed": len(new)}


class Answer(BaseModel):
    field: str = Field(max_length=40)
    value: str = Field(max_length=300)


class Answers(BaseModel):
    answers: list[Answer] = Field(min_length=1, max_length=30)


@router.get("/cases/{case_id}/subjects/{subject_id}/coverage")
async def subject_coverage(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """For each known detail: whether it has been searched with the sources set up here, and what it found. For
    each kind of detail not known: what knowing it would add. And questions that help remember forgotten ones."""
    from argus.intel.search_coverage import coverage

    await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id)
    return coverage(data or {}, _available())


@router.post("/cases/{case_id}/subjects/{subject_id}/coverage/answers")
async def add_answers(case_id: str, subject_id: str, body: Answers, request: Request,
                      ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Add what the person or the client remembered to the known details. Nothing is searched until you search."""
    from argus.intel.search_coverage import add_answers as merge

    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)
    merged, added = merge(subject["known"], [a.model_dump() for a in body.answers])
    if not added:
        raise HTTPException(status_code=409, detail="Nothing new: every answer is already known")
    known = _clean(merged, subject["known"].get("photo_hash"))

    def apply(row: SubjectRow, data: dict[str, Any]) -> None:
        data["known"] = known
        _settle(data)

    updated, _ = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.answers", subject_id,
                details={"case": case_id, "fields": sorted({a["field"] for a in added}), "count": len(added)})  # fmt: skip
    return {"added": added, "subject": updated}


@router.post("/cases/{case_id}/subjects/{subject_id}/photo")
async def add_photo(case_id: str, subject_id: str, request: Request, file: UploadFile = File(...),
                    ws: WorkspaceContext = ANALYST):  # fmt: skip
    """A known photo of the person. Only a fingerprint of it is kept (to recognise the same picture on a
    profile found); the image itself is not stored."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    data = await file.read(MAX_PHOTO + 1)
    if len(data) > MAX_PHOTO:
        raise HTTPException(status_code=413, detail="The photo is larger than 5 MB")
    digest = await asyncio.to_thread(fingerprint, data)
    if digest is None:
        raise HTTPException(status_code=422, detail="That is not a photo Argus can recognise again (too small, "
                                                    "blank, or not an image)")  # fmt: skip

    def apply(row: SubjectRow, d: dict[str, Any]) -> None:
        d["known"] = {**d.get("known", {}), "photo_hash": digest}
        _settle(d)

    updated, _ = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.photo", subject_id, details={"case": case_id})
    return updated


@router.delete("/cases/{case_id}/subjects/{subject_id}/photo")
async def remove_photo(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, d: dict[str, Any]) -> None:
        d["known"] = {**d.get("known", {}), "photo_hash": None}
        _settle(d)

    updated, _ = await request.app.state.subjects.change(subject_id, apply)
    return updated


# ---------------------------------------------------------------------------- runs
@router.post("/cases/{case_id}/subjects/{subject_id}/run", status_code=202)
async def run_subject(case_id: str, subject_id: str, body: RunRequest, request: Request,
                      ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Search from everything known (not searched before, unless ``fresh``). Runs in the background."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    if not body.confirmed:
        raise HTTPException(status_code=422, detail="Confirm there is a legitimate purpose for researching this person")
    await _basis(request, ws, case, for_people=True)
    return await start(request.app, case, subject, ws.principal, ws.id, rounds=body.rounds, fresh=body.fresh,
                       reason="manual", request=request)  # fmt: skip


@router.post("/cases/{case_id}/subjects/{subject_id}/run/cancel")
async def cancel_subject_run(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """Stop the search: a scan already running finishes, and nothing after it starts."""
    await _subject(request, ws, case_id, subject_id)

    def apply(row: SubjectRow, data: dict[str, Any]) -> bool:
        run = data.get("run") or {}
        if row.status != "running" or run.get("status") != "running":
            return False
        data["run"] = {**run, "status": "cancelled", "finished_at": _now()}
        row.status = "idle"
        return True

    updated, stopped = await request.app.state.subjects.change(subject_id, apply)
    if not stopped:
        raise HTTPException(status_code=409, detail="No search is running for this person")
    await audit(request, ws.principal, "subject.cancel", subject_id, details={"case": case_id})
    return updated


async def start(app: Any, case: dict[str, Any], subject: dict[str, Any], principal: Principal, workspace_id: str, *,
                rounds: int, fresh: bool, reason: str, request: Request | None = None) -> dict[str, Any]:  # fmt: skip
    """Start a run for a subject (by hand, after a confirmation, or by its watch)."""
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to search from it")
    settings = app.state.settings
    route = route_for(settings, case, None)  # 409 if it would expose an anonymous case
    data = await app.state.subjects.data(subject["id"]) or {}
    first = S.searches(data.get("known") or {}, set() if fresh else S.searched_keys(data), _available(), _guessed(data))
    if not first:
        raise HTTPException(status_code=409, detail="Everything known about this person has already been searched with "
                                                    "every source set up. Add a detail, confirm a candidate, or search "
                                                    "everything again")  # fmt: skip
    for search in first:
        if search["kind"] == "website" and not settings.allow_private_targets:
            try:
                validate_scan_target(search["value"], S.SEARCHES["website"]["type"])
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=f"{search['value']}: {exc}") from exc
    if not await app.state.scan_limiter.allow(principal.key_id):
        raise HTTPException(status_code=429, detail="Scan rate limit exceeded")
    run_id = f"sr_{secrets.token_hex(8)}"
    steps = [{**s, "round": 1, "status": "pending", "detail": ""} for s in first[:MAX_SEARCHES]]
    run = {"id": run_id, "status": "running", "reason": reason, "rounds": rounds, "by": principal.name,
           "owner": settings.instance_id, "started_at": _now(), "finished_at": None, "steps": steps, "new": 0,
           "route": route.name if route else "direct", "passive_only": case["opsec_mode"] == "anonymous"}  # fmt: skip

    def claim(row: SubjectRow, data: dict[str, Any]) -> bool:
        if row.status == "running":
            return False
        row.status = "running"
        data["run"] = run
        return True

    updated, claimed = await app.state.subjects.change(subject["id"], claim)
    if not claimed:
        raise HTTPException(
            status_code=409, detail="A search is already running for this person; wait for it or stop it"
        )
    details = {"case": case["id"], "searches": len(steps), "rounds": rounds, "reason": reason,
               "route": run["route"], "purpose": case["purpose"], "authorization": case.get("authorization") or ""}  # fmt: skip
    if request is not None:
        await audit(request, principal, "subject.run", subject["id"], details=details)
    else:
        await app.state.audit.record(principal, "subject.run", subject["id"], "success", None, details, workspace_id)
    runner = SubjectRun(app, subject["id"], run_id, case, principal, workspace_id, route, rounds, reason=reason)
    task = asyncio.create_task(runner.run(), name=f"subject-{run_id}")
    RUNS[run_id] = task
    task.add_done_callback(lambda _t: RUNS.pop(run_id, None))
    return updated


class SubjectRun:
    """Searches each known detail, merges and scores what is found, and follows the best matches."""

    def __init__(self, app: Any, subject_id: str, run_id: str, case: dict[str, Any], principal: Principal,
                 workspace_id: str, route: Any, rounds: int, reason: str = "manual"):  # fmt: skip
        self.app, self.subject_id, self.run_id, self.case, self.reason = app, subject_id, run_id, case, reason
        self.principal, self.workspace_id, self.route, self.rounds = principal, workspace_id, route, rounds
        self.new_ids: list[str] = []
        self.available: set[str] | None = None  # the sources that can run here, set when the run starts

    async def _change(self, fn: Any) -> Any:
        _, result = await self.app.state.subjects.change(self.subject_id, fn)
        return result

    def _mine(self, row: SubjectRow, data: dict[str, Any]) -> dict[str, Any] | None:
        run = data.get("run") or {}
        return run if run.get("id") == self.run_id and run.get("status") == "running" else None

    async def _finish(self, status: str, error: str | None = None) -> None:
        def apply(row: SubjectRow, data: dict[str, Any]) -> None:
            run = self._mine(row, data)
            if run is None:
                return
            data["run"] = {**run, "status": status, "finished_at": _now(), **({"error": error[:300]} if error else {})}
            row.status = "idle"

        await self._change(apply)
        if self.reason == "watch" and status == "completed":
            await self._alert()
        if status == "completed":
            await self._capture_likely()

    async def _capture_likely(self) -> None:
        """With the option on, preserve the pages of this search's new likely candidates."""
        data = await self.app.state.subjects.data(self.subject_id) or {}
        if not (data.get("options") or {}).get("capture_likely"):
            return
        subject = await self.app.state.subjects.get(self.subject_id)
        picked = [c for c in (data.get("candidates") or {}).values()
                  if c["id"] in self.new_ids and c.get("status") == "open" and c.get("verdict") == "likely"
                  and str(c.get("url") or "").startswith(("https://", "http://")) and not c.get("capture")][:MAX_LIKELY_CAPTURES]  # fmt: skip
        for cand in picked:
            await _mark_capture(self.app, self.subject_id, cand["id"], {"status": "capturing", "at": _now()})
            task = asyncio.create_task(_capture_confirmed(self.app, self.case, subject or {"id": self.subject_id,
                                       "name": ""}, cand, self.principal, self.workspace_id, likely=True))  # fmt: skip
            CAPTURES.add(task)
            task.add_done_callback(CAPTURES.discard)

    async def _alert(self) -> None:
        """A watch found new candidates worth looking at: one alert, naming neither the person nor the accounts
        (alerts can be sent to chat and email); the details stay in the case."""
        subject = await self.app.state.subjects.get(self.subject_id)
        if subject is None:
            return
        worth = [c for c in subject["candidates"] if c["id"] in self.new_ids and c.get("status") == "open"
                 and c.get("verdict") in ("likely", "possible")]  # fmt: skip
        if not worth:
            return
        likely = sum(1 for c in worth if c["verdict"] == "likely")
        plural = "s" if len(worth) != 1 else ""
        alert = await self.app.state.monitors.create_alert(
            monitor_id=None, investigation_id="", previous_investigation_id="", target=f"case {self.case['id']}",
            severity="medium" if likely else "low",
            headline=f"Known-details watch: {len(worth)} new candidate{plural} to review ({likely} likely)",
            summary={"subject_watch": {"case_id": self.case["id"], "subject_id": self.subject_id,
                                       "new_count": len(worth), "likely": likely}},
            workspace_id=self.workspace_id, public_url=self.app.state.settings.public_url,
        )  # fmt: skip
        await self.app.state.audit.record(self.principal, "subject_watch.alert", alert["id"], "success", None,
                                          {"subject": self.subject_id, "case": self.case["id"],
                                           "new": len(worth)}, self.workspace_id)  # fmt: skip

    async def run(self) -> None:
        try:
            await self._run()
        except asyncio.CancelledError:
            await self._finish("interrupted")
            raise
        except Exception as exc:
            logger.exception("Subject run %s failed", self.run_id)
            await self._finish("failed", str(exc))

    async def _run(self) -> None:
        available = self.available = _available()
        while True:

            def next_step(row: SubjectRow, data: dict[str, Any]) -> tuple[int, dict[str, Any]] | bool | None:
                run = self._mine(row, data)
                if run is None:
                    return False  # stopped
                for index, step in enumerate(run["steps"]):
                    if step["status"] == "pending":
                        step["status"], step["started_at"] = "running", _now()
                        data["run"] = run
                        return index, dict(step)
                return None

            picked = await self._change(next_step)
            if picked is False:
                return
            if picked is None:  # every step done: follow the best new matches, or finish
                if not await self._follow():
                    failed = await self._change(lambda row, data: all(
                        s["status"] == "failed" for s in (data.get("run") or {}).get("steps", [])))  # fmt: skip
                    await self._finish("failed" if failed else "completed")
                    return
                continue
            index, step = picked
            try:
                status, detail, found = await self._search(step, available)
            except QuotaExceeded as exc:
                status, detail, found = "failed", str(exc), []
            except Exception as exc:  # one search failing never stops the others
                logger.exception("Subject run %s search failed", self.run_id)
                status, detail, found = "failed", f"{type(exc).__name__}: {exc}"[:300], []
            if found:
                try:  # the town each record gives, as one place (1.219.0: needs GeoNames loaded)
                    await gazetteer.tag(found)
                except Exception:
                    logger.exception("Subject run %s: places not resolved", self.run_id)

            def record(row: SubjectRow, data: dict[str, Any], index: int = index, step: dict[str, Any] = step,
                       status: str = status, detail: str = detail, found: list = found) -> None:  # fmt: skip
                run = data.get("run") or {}
                if run.get("id") != self.run_id:
                    return
                skip = S.known_keys(data.get("known") or {}) | set(data.get("rejected") or [])
                if step.get("generated"):  # an earlier search took other people's generated pictures for theirs
                    S.drop_generated_picture(data["candidates"], step["value"])
                new = S.merge(data["candidates"], found, skip=skip, known=data.get("known") or {})
                learned = S.from_known_accounts(data, found)  # what the person's own accounts show
                self.new_ids += [c["id"] for c in new]
                done = step.get("done") or S.done_key(step, data.get("known") or {}, self.available)
                searched = list(dict.fromkeys([*(data.get("searched") or []), done]))
                data["searched"] = searched[-500:]
                run["steps"][index].update(status=status, detail=detail + (f"; {len(new)} new" if found else "")
                                           + (f"; {learned} to learn from your known accounts" if learned else ""),
                                           finished_at=_now(), investigation_id=step.get("investigation_id"))  # fmt: skip
                run["new"] = run.get("new", 0) + len(new)
                data["run"] = run

            await self._change(record)

    async def _follow(self) -> bool:
        """Queue searches for details that became known meanwhile, and from new candidates that match very well
        if rounds are left. True if any."""

        def apply(row: SubjectRow, data: dict[str, Any]) -> bool:
            run = self._mine(row, data)
            if run is None:
                return False
            last = max((s["round"] for s in run["steps"]), default=1)
            searched = S.searched_keys(data) | {s["key"] for s in run["steps"]}
            added = 0
            # Details that became known while this ran (a confirmation, an accepted suggestion): search them too.
            for search in S.searches(data.get("known") or {}, searched, self.available, _guessed(data)):
                if len(run["steps"]) >= MAX_SEARCHES:
                    break
                searched.add(search["key"])
                run["steps"].append({**search, "round": last, "status": "pending", "detail": ""})
                added += 1
            if last >= self.rounds or len(run["steps"]) >= MAX_SEARCHES:
                data["run"] = run
                return bool(added)
            for cand in data["candidates"].values():
                if cand.get("status") != "open" or (cand.get("score") or 0) < S.AUTO_FOLLOW:
                    continue
                if cand["id"] not in self.new_ids:
                    continue
                follow = S.follow_up(cand)
                if follow is None or len(run["steps"]) >= MAX_SEARCHES:
                    continue
                follow["done"] = S.done_key(follow, data.get("known") or {}, self.available)
                if follow["key"] in searched or follow["done"] in searched:
                    continue
                searched.add(follow["key"])
                run["steps"].append({**follow, "round": last + 1, "status": "pending", "detail": ""})
                added += 1
            data["run"] = run
            return bool(added)

        return bool(await self._change(apply))

    async def _search(self, step: dict[str, Any], available: set[str]) -> tuple[str, str, list[dict[str, Any]]]:
        spec = S.SEARCHES[step["kind"]]
        modules = [m for m in spec["modules"] if m in available]
        if not modules:
            return "skipped", "None of the sources for this can run here", []
        settings = self.app.state.settings
        config = ScanConfig(
            target=step["value"], target_type=spec["type"], max_depth=spec["depth"], enabled_modules=modules,
            passive_only=self.case["opsec_mode"] == "anonymous", handle_variants=bool(spec.get("variants")),
            allow_private_targets=settings.allow_private_targets,
            hints={**S.hints((await self.app.state.subjects.data(self.subject_id) or {}).get("known") or {}),
                   **(spec.get("hints") or {})},
        )  # fmt: skip
        purpose = f"{self.case['purpose']} (known details)"[:500]
        scan: ScanFn = self.app.state.playbook_scan
        investigation_id, graph = await scan(self.app, config, by=self.principal.name, purpose=purpose,
                                             workspace_id=self.workspace_id, egress=self.route)  # fmt: skip
        step["investigation_id"] = investigation_id
        try:
            await self.app.state.audit.record(
                self.principal, "scan.start", investigation_id, "success", None,
                {"target": step["value"], "target_type": spec["type"].value, "case": self.case["id"], "modules": modules,
                 "route": self.route.name if self.route else "direct", "passive_only": config.passive_only,
                 "purpose": purpose, "subject": self.subject_id}, self.workspace_id)  # fmt: skip
        except Exception:
            logger.exception("Failed to write audit event scan.start")
        await self.app.state.cases.add_item(
            self.case["id"], by=self.principal.name, kind="scan", title=step["value"], body="",
            data={"investigation_id": investigation_id, "target": step["value"], "subject": self.subject_id},
            occurred_at=None,
        )  # fmt: skip
        found = S.from_graph(graph, step, investigation_id)
        if step.get("guessed"):
            S.mark_guessed(found)
        if step["kind"] == "wallet":
            await self._wallet(graph, step["value"])
        if step["kind"] == "photo" and any(e.metadata.get("generated_picture") for e in graph.get_all_entities()):
            step["generated"] = True
            return "skipped", "The site drew this picture itself (they never chose a photo): nothing to match", []
        return "done", f"Found {graph.node_count} items", found

    async def _wallet(self, graph: Any, address: str) -> None:
        """Keep what the wallet sources found, suggest addresses of the same wallet, and alert on sanctions."""
        from argus.intel import person_wallets as W

        facts = W.facts(graph, address, _now())

        def apply(row: SubjectRow, d: dict[str, Any]) -> bool:
            before = (d.get("wallet_facts") or {}).get(facts["address"]) or {}
            d.setdefault("wallet_facts", {})[facts["address"]] = facts
            known = d.get("known") or {}
            dismissed = set(d.get("dismissed_suggestions") or [])
            pending = {x["id"] for x in d.get("suggestions") or []}
            new = [x for x in W.suggestions(facts) if x["id"] not in dismissed and x["id"] not in pending
                   and not S._known_has(known, "wallets", x["value"]) and S._usable("wallets", x["value"])]  # fmt: skip
            d["suggestions"] = [*(d.get("suggestions") or []), *new][-S.MAX_SUGGESTIONS :]
            flagged = bool(facts.get("sanctions") or facts.get("sanctioned_counterparties"))
            return flagged and not (before.get("sanctions") or before.get("sanctioned_counterparties"))

        _, newly_flagged = await self.app.state.subjects.change(self.subject_id, apply)
        if newly_flagged:
            alert = await self.app.state.monitors.create_alert(
                monitor_id=None, investigation_id="", previous_investigation_id="", target=f"case {self.case['id']}",
                severity="high", headline="A known wallet is sanctioned, or paid a sanctioned address",
                summary={"subject_wallet": {"case_id": self.case["id"], "subject_id": self.subject_id}},
                workspace_id=self.workspace_id, public_url=self.app.state.settings.public_url,
            )  # fmt: skip
            await self.app.state.audit.record(self.principal, "subject_wallet.alert", alert["id"], "success", None,
                                              {"subject": self.subject_id, "case": self.case["id"]},
                                              self.workspace_id)  # fmt: skip


# ---------------------------------------------------------------------------- the weekly watch
@router.put("/cases/{case_id}/subjects/{subject_id}/watch")
async def set_watch(case_id: str, subject_id: str, body: WatchRequest, request: Request,
                    ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Search again every week from everything known, and raise an alert when new candidates turn up."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    if body.on:
        _open(case)
        route_for(request.app.state.settings, case, None)  # an anonymous case needs its route
        if not subject["watch"]:
            await request.app.state.quotas.check(ws.id, "watches")
    updated = await request.app.state.subjects.set_watch(subject_id, body.on, WATCH_DAYS, by=ws.principal.name)
    await audit(request, ws.principal, "subject.watch", subject_id, details={"case": case_id, "on": body.on})
    return updated


WATCH_POLL_SECONDS = 3600


async def watch_tick(app: Any) -> list[str]:
    """Start the searches of the watches that are due. Each is claimed first, so one replica runs it."""
    started = []
    from argus.accounts import hosted

    for row in await app.state.subjects.due():
        if not await hosted.runs_scheduled(app.state, row.workspace_id):
            continue  # its plan doesn't allow scheduled work now (kept for when it does)
        if not await app.state.subjects.claim_watch(row.id, WATCH_DAYS):
            continue
        case = await app.state.cases.info(row.case_id)
        principal = Principal(key_id="subject-watch", name=f"{(row.data or {}).get('watch_by') or 'scheduler'} "
                                                           "(weekly watch)", role=Role.ANALYST)  # fmt: skip
        outcome, detail = "started", ""
        if case is None or case["status"] != "open":
            outcome, detail = "stopped", "The case is closed: the watch was turned off"
            await app.state.subjects.set_watch(row.id, False, WATCH_DAYS)
        else:
            try:
                subject = await app.state.subjects.get(row.id)
                await start(app, case, subject, principal, row.workspace_id, rounds=1, fresh=True, reason="watch")
                started.append(row.id)
                try:
                    rechecked = await recheck_subject(app, case, row.id, principal, row.workspace_id)
                    detail = rechecked["summary"] if rechecked["checked"] else ""
                except Exception as exc:  # the search started; only the re-check failed
                    logger.exception("Re-checking the findings of %s failed", row.id)
                    detail = f"Findings not re-checked ({getattr(exc, 'detail', None) or type(exc).__name__})"
            except HTTPException as exc:
                outcome, detail = "refused", str(exc.detail)
            except QuotaExceeded as exc:
                outcome, detail = "refused", str(exc)
        await app.state.subjects.note_watch(row.id, {"at": _now(), "outcome": outcome, "detail": detail})
    return started


async def watch_forever(app: Any, poll_seconds: float = WATCH_POLL_SECONDS) -> None:
    from argus.security import vault

    while True:
        try:
            if vault.ready():
                await watch_tick(app)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Known-details watch tick failed")
        await asyncio.sleep(poll_seconds)


# ---------------------------------------------------------------------------- review
@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/confirm")
async def confirm_candidate(case_id: str, subject_id: str, candidate_id: str, body: Decision, request: Request,
                            ws: WorkspaceContext = ANALYST):  # fmt: skip
    """It is theirs: it becomes a known detail, the rest are scored again, and it goes into the case."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, data: dict[str, Any]) -> dict[str, Any] | None:
        cand = data["candidates"].get(candidate_id)
        if cand is None:
            return None
        if cand.get("status") == "confirmed":
            return {"repeat": True}
        if cand.get("status") != "open":
            raise HTTPException(status_code=409, detail="Reopen the rejected finding before confirming it.")
        cand.pop("decision_place_id", None)
        cand["decision_id"] = f"item_{secrets.token_hex(8)}"
        cand.update(status="confirmed", decided_by=ws.principal.name, decided_at=_now(), note=body.note,
                    decided_ref=R.ref(ws.principal.key_id))  # fmt: skip
        before = data.get("known") or {}
        data["known"] = S.add_to_known(before, cand)
        field = {"profile": "profiles", "username": "usernames", "email": "emails", "phone": "phones"}.get(cand["kind"])
        if field and cand["value"] in data["known"][field] and cand["value"] not in before.get(field, []):
            cand["introduced_field"] = field
        review = R.start(cand, data, row.name, by="Argus", at=_now(),
                         review_all=bool((data.get("options") or {}).get("review_all")))  # fmt: skip
        if review:
            cand["review"] = review
        else:
            cand.pop("review", None)
        S.record_learned(data, S.confirm_learned(before, data["known"], cand), by=ws.principal.name, at=_now())
        town = str((cand.get("facts") or {}).get("location") or "").split(",")[0].strip()[:120]
        if len(town) >= 2 and town.casefold() != str(before.get("city") or "").casefold():
            cand["decision_place_id"] = f"item_{secrets.token_hex(8)}"
        _settle(data)
        dismissed = set(data.get("dismissed_suggestions") or [])
        pending = {x["id"] for x in data.get("suggestions") or []}
        new = [x for x in S.suggestions(cand, data["known"]) if x["id"] not in dismissed and x["id"] not in pending]
        if (data.get("options") or {}).get("auto_search_found"):
            auto = S.auto_pick(new)
            if auto:  # contact details and accounts it shows: added and searched without ticking
                data["known"] = S.accept_suggestions(data["known"], auto)
                S.record_learned(data, auto, by=ws.principal.name, at=_now())
                _settle(data)
                taken = {x["id"] for x in auto}
                new = [x for x in new if x["id"] not in taken]
                cand = {**cand, "auto_added": len(auto)}
        data["suggestions"] = [*(data.get("suggestions") or []), *new][-S.MAX_SUGGESTIONS :]
        return dict(cand)

    async def record(session, row, decision):
        if not decision or decision.get("repeat"):
            return
        moment = datetime.now(UTC)
        reasons = "; ".join(decision.get("agree") or []) or "confirmed by the investigator"
        session.add(
            CaseItemRow(
                id=decision["decision_id"],
                case_id=row.case_id,
                kind="entity",
                title=decision["label"][:300],
                body=f"Confirmed as belonging to {row.name} ({reasons}) {body.note}".strip()[:5000],
                data={
                    "type": S.CASE_ITEM_TYPES.get(decision["kind"], "other"),
                    "value": decision["value"],
                    "attributes": {
                        "subject": row.id,
                        "candidate": candidate_id,
                        "score": decision.get("score"),
                        "platform": decision.get("platform") or "",
                    },
                },
                created_by=ws.principal.name,
                created_at=moment,
                updated_at=moment,
            )
        )
        if decision.get("decision_place_id"):
            town = str(decision["facts"]["location"]).split(",")[0].strip()[:120]
            session.add(
                CaseItemRow(
                    id=decision["decision_place_id"],
                    case_id=row.case_id,
                    kind="entity",
                    title=town,
                    body=f"{row.name}: location stated on {decision['label']}"[:2000],
                    data={
                        "type": "location",
                        "value": town,
                        "attributes": {"subject": row.id, "candidate": candidate_id},
                    },
                    created_by=ws.principal.name,
                    created_at=moment,
                    updated_at=moment,
                )
            )
        parent = await session.get(CaseRow, row.case_id)
        parent.updated_at = moment

    subject, cand = await request.app.state.subjects.change(subject_id, apply, related=record)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    if cand.get("repeat"):
        return subject
    await audit(request, ws.principal, "subject.confirm", subject_id,
                details={"case": case_id, "candidate": candidate_id, "kind": cand["kind"], "score": cand.get("score"),
                         "auto_added": cand.get("auto_added", 0), "review": (cand.get("review") or {}).get("state"),
                         "authorization": case.get("authorization") or ""})  # fmt: skip
    if cand.get("review"):
        await _review_alert(request, ws, case, subject, cand, "Second review needed")
    if body.capture and str(cand.get("url") or "").startswith(("https://", "http://")):
        await _mark_capture(request.app, subject_id, candidate_id, {"status": "capturing", "at": _now()})
        task = asyncio.create_task(_capture_confirmed(request.app, case, subject, cand, ws.principal, ws.id),
                                   name=f"capture-{candidate_id}")  # fmt: skip
        CAPTURES.add(task)
        task.add_done_callback(CAPTURES.discard)
    if body.search:
        subject = await _search_new(request, case, subject, ws, reason="confirmed")
    return subject


async def _place_item(app: Any, case_id: str, subject: dict[str, Any], town: str, why: str, by: str) -> None:
    """A town the person is linked to, as a place on the case's map (town level only, to be looked up
    on the map by the investigator; never a street address worked out by Argus)."""
    town = str(town or "").split(",")[0].strip()[:120]
    if not town or len(town) < 2:
        return
    for item in await app.state.cases.items(case_id):
        data = item.get("data") or {}
        if (
            item["kind"] == "entity"
            and data.get("type") == "location"
            and str(data.get("value") or "").lower() == town.lower()
        ):
            return
    await app.state.cases.add_item(case_id, by=by, kind="entity", title=town[:300],
                                   body=f"{subject['name']}: {why}"[:2000],
                                   data={"type": "location", "value": town, "attributes": {"subject": subject["id"]}},
                                   occurred_at=None)  # fmt: skip


CAPTURES: set[asyncio.Task[None]] = set()  # captures in progress, kept referenced until done


async def _mark_capture(app: Any, subject_id: str, candidate_id: str, state: dict[str, Any]) -> None:
    def apply(row: SubjectRow, data: dict[str, Any]) -> None:
        cand = data["candidates"].get(candidate_id)
        if cand is not None:
            cand["capture"] = state

    await app.state.subjects.change(subject_id, apply)


async def _capture_confirmed(app: Any, case: dict[str, Any], subject: dict[str, Any], cand: dict[str, Any],
                             principal: Principal, workspace_id: str, *, likely: bool = False) -> None:  # fmt: skip
    """Preserve a confirmed account's page as evidence, through the case's route, before it can change."""
    try:
        route = route_for(app.state.settings, case, None)
        capture = await capture_url(cand["url"], app.state.settings, route)
        stored = await app.state.cases.add_capture(case["id"], workspace_id, capture, by=principal.name,
                                                   note=(f"Captured as a likely match for {subject['name']} (not confirmed)"
                                                         if likely else
                                                         f"Captured when confirmed as belonging to {subject['name']}"))  # fmt: skip
    except (CaptureError, HTTPException, QuotaExceeded) as exc:
        detail = getattr(exc, "detail", None) or str(exc)
        await _mark_capture(
            app, subject["id"], cand["id"], {"status": "failed", "detail": str(detail)[:300], "at": _now()}
        )
        return
    except Exception as exc:
        logger.exception("Capture of %s failed", cand["url"])
        await _mark_capture(
            app, subject["id"], cand["id"], {"status": "failed", "detail": type(exc).__name__, "at": _now()}
        )
        return
    await _mark_capture(app, subject["id"], cand["id"], {"status": "done", "evidence_id": stored["id"],
                                                         "digest": stored["digest"], "at": _now()})  # fmt: skip
    try:
        await app.state.audit.record(principal, "evidence.capture", stored["id"], "success", None,
                                     {"case": case["id"], "url": cand["url"], "digest": stored["digest"],
                                      "subject": subject["id"], "reason": "likely candidate" if likely else "confirmed account",
                                      "authorization": case.get("authorization") or ""}, workspace_id)  # fmt: skip
    except Exception:
        logger.exception("Failed to write audit event evidence.capture")


async def _search_new(request: Request, case: dict[str, Any], subject: dict[str, Any], ws: WorkspaceContext,
                      reason: str) -> dict[str, Any]:  # fmt: skip
    """Search whatever is known but not searched yet. A search already running picks it up itself."""
    data = await request.app.state.subjects.data(subject["id"]) or {}
    if not S.searches(data.get("known") or {}, S.searched_keys(data), _available()):
        return subject
    if subject["status"] == "running":
        return {**subject, "search_note": "The search already running will search it too"}
    try:
        return await start(request.app, case, subject, ws.principal, ws.id, rounds=1, fresh=False, reason=reason,
                           request=request)  # fmt: skip
    except HTTPException as exc:
        return {**subject, "search_refused": exc.detail}


class SuggestionDecision(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=50)
    search: bool = Field(default=True, description="Accepting: search from them straight away")


@router.post("/cases/{case_id}/subjects/{subject_id}/suggestions/accept")
async def accept_suggestions(case_id: str, subject_id: str, body: SuggestionDecision, request: Request,
                             ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Add the ticked suggestions (found on confirmed accounts) to what is known, and search from them."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    wanted = set(body.ids)

    def apply(row: SubjectRow, data: dict[str, Any]) -> list[dict[str, Any]]:
        picked = [x for x in data.get("suggestions") or [] if x["id"] in wanted]
        if not picked:
            return []
        data["known"] = S.accept_suggestions(data.get("known") or {}, picked)
        guessed = [S.norm_username(x["value"]) for x in picked if x.get("via") == "guess"]
        if guessed:  # searched like any username, but what they find is graded possible
            data["guessed_usernames"] = list(dict.fromkeys([*(data.get("guessed_usernames") or []), *guessed]))[-200:]
        data["suggestions"] = [x for x in data.get("suggestions") or [] if x["id"] not in wanted]
        S.record_learned(data, picked, by=ws.principal.name, at=_now())
        _settle(data)
        return picked

    try:
        subject, picked = await request.app.state.subjects.change(subject_id, apply)
    except S.KnownDetailsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not picked:
        raise HTTPException(status_code=404, detail="No such suggestions")
    for x in picked:
        if x["field"] == "city":
            await _place_item(
                request.app, case_id, subject, x["value"], f"town learned from {x['from']}", ws.principal.name
            )
    await audit(request, ws.principal, "subject.learn", subject_id,
                details={"case": case_id, "fields": sorted({x["field"] for x in picked}), "count": len(picked),
                         "read_by_claude": sum(1 for x in picked if x.get("via") == "claude")})  # fmt: skip
    if body.search:
        subject = await _search_new(request, case, subject, ws, reason="learned")
    return subject


@router.post("/cases/{case_id}/subjects/{subject_id}/suggestions/dismiss")
async def dismiss_suggestions(case_id: str, subject_id: str, body: SuggestionDecision, request: Request,
                              ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Not useful: they are not suggested again."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    wanted = set(body.ids)

    def apply(row: SubjectRow, data: dict[str, Any]) -> int:
        before = len(data.get("suggestions") or [])
        data["suggestions"] = [x for x in data.get("suggestions") or [] if x["id"] not in wanted]
        data["dismissed_suggestions"] = list(dict.fromkeys([*(data.get("dismissed_suggestions") or []), *wanted]))[
            -500:
        ]
        return before - len(data["suggestions"])

    subject, removed = await request.app.state.subjects.change(subject_id, apply)
    if not removed:
        raise HTTPException(status_code=404, detail="No such suggestions")
    return subject


class ForgetRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=50, description="Entries of what Argus learned")


@router.post("/cases/{case_id}/subjects/{subject_id}/learned/forget")
async def forget_learned(case_id: str, subject_id: str, body: ForgetRequest, request: Request,
                         ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Take details learned from confirmed accounts back out of what is known: they no longer score
    candidates or start searches, and are not suggested again. Searches already made are not undone."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    wanted = set(body.ids)

    def apply(row: SubjectRow, data: dict[str, Any]) -> list[dict[str, Any]]:
        entries = [e for e in data.get("learned") or [] if e["id"] in wanted]
        if not entries:
            return []
        data["known"] = S.forget(data.get("known") or {}, entries)
        data["learned"] = [e for e in data.get("learned") or [] if e["id"] not in wanted]
        data["dismissed_suggestions"] = list(
            dict.fromkeys([*(data.get("dismissed_suggestions") or []), *(e["id"] for e in entries)])
        )[-500:]
        _settle(data)
        return entries

    subject, entries = await request.app.state.subjects.change(subject_id, apply)
    if not entries:
        raise HTTPException(status_code=404, detail="Nothing like that was learned")
    await audit(request, ws.principal, "subject.forget", subject_id,
                details={"case": case_id, "fields": sorted({e["field"] for e in entries}), "count": len(entries)})  # fmt: skip
    return subject


class ReadRequest(BaseModel):
    ai_acknowledged: bool = Field(description="Confirms this account's public text may be sent to Anthropic")


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/read")
async def read_candidate(case_id: str, subject_id: str, candidate_id: str, body: ReadRequest, request: Request,
                         ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Claude reads a confirmed account and lists what it states about the person (other names, town,
    jobs, schools, accounts, contact details). Each must quote the account word for word; they become
    suggestions to tick, like the ones Argus finds itself."""
    from argus.accounts import ai_billing
    from argus.accounts.connect_client import ai_access
    from argus.intel.analyst import AnalystError

    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if not body.ai_acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that this account's text may be sent to Anthropic")
    if ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst is not set up (an Argus account or your own "
                                                    "Claude key is needed)")  # fmt: skip
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(candidate_id)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    if cand.get("status") != "confirmed":
        raise HTTPException(status_code=409, detail="Only an account you confirmed as theirs is read")
    material = S.learn_material(cand)
    if len(material.splitlines()) < 2:
        raise HTTPException(status_code=422, detail="This account shows nothing for Claude to read")
    if not await _read_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many accounts read at once; try again in a minute")
    details = {"case": case_id, "candidate": candidate_id, "via": ai_access(), "characters": len(material),
               "anonymous_case": case["opsec_mode"] == "anonymous"}  # fmt: skip
    await ai_gate(request, ws, f"learn:{candidate_id}",
                           "Send a confirmed account to the AI analyst to read")  # fmt: skip
    try:
        answer = await ai_billing.run(request.app, ws.id, "learn", material, by=ws.principal.name)
    except AnalystError as exc:
        await audit(request, ws.principal, "subject.read_account", subject_id, outcome="failure",
                    details={**details, "error": exc.detail[:200]})  # fmt: skip
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc

    def apply(row: SubjectRow, d: dict[str, Any]) -> dict[str, int]:
        latest = d["candidates"].get(candidate_id)
        if not latest or latest.get("status") != "confirmed" or S.learn_material(latest) != material:
            raise HTTPException(status_code=409, detail="The finding changed while being reviewed.")
        found, dropped = S.ai_suggestions(d["candidates"][candidate_id], d.get("known") or {}, answer["output"],
                                          material)  # fmt: skip
        dismissed = set(d.get("dismissed_suggestions") or [])
        pending = {x["id"] for x in d.get("suggestions") or []}
        new = [x for x in found if x["id"] not in dismissed and x["id"] not in pending]
        d["suggestions"] = [*(d.get("suggestions") or []), *new][-S.MAX_SUGGESTIONS :]
        d["candidates"][candidate_id]["read"] = {"at": _now(), "by": ws.principal.name, "found": len(new),
                                                 "dropped": dropped}  # fmt: skip
        return {"found": len(new), "dropped": dropped}

    subject, counts = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.read_account", subject_id,
                details={**details, **counts, "model": answer.get("model")})  # fmt: skip
    return {**subject, "read": {**counts, "credits": answer.get("credits"), "model": answer.get("model")}}


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/reject")
async def reject_candidate(case_id: str, subject_id: str, candidate_id: str, body: Decision, request: Request,
                           ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Not theirs: it is never suggested for this person again."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, data: dict[str, Any]) -> dict[str, Any] | None:
        cand = data["candidates"].get(candidate_id)
        if cand is None:
            return None
        if cand.get("status") == "rejected":
            return {"repeat": True}
        if cand.get("status") == "confirmed":
            if not cand.get("decision_id"):
                # Confirmed before 1.156.0: no linked case item and no record of which known detail it added.
                # Its learned details are withdrawn as usual; its case items are found by value (below), and
                # a known detail it may have added stays, to be removed by hand (it may have been typed in).
                cand["legacy_decision"] = True
            S.withdraw_learned(data, cand)
        cand.update(status="rejected", decided_by=ws.principal.name, decided_at=_now(), note=body.note)
        data["rejected"] = list(dict.fromkeys([*(data.get("rejected") or []), cand["key"]]))[-2000:]
        _settle(data)
        return dict(cand)

    async def withdraw(session, row, decision):
        if not decision or decision.get("repeat"):
            return
        items = []
        if decision.get("decision_id"):
            for item_id in (decision["decision_id"], decision.get("decision_place_id")):
                item = await session.get(CaseItemRow, item_id) if item_id else None
                if item and item.case_id == row.case_id:
                    items.append(item)
        elif decision.get("legacy_decision"):
            items = await _legacy_items(session, row, decision)
        for item in items:
            if item.kind == "entity":
                item.kind = "note"
                item.title = f"Withdrawn attribution: {item.title}"[:300]
                item.body = f"Withdrawn by {ws.principal.name} on {decision['decided_at']}. {body.note}\nPrevious decision: {item.body}"
                item.updated_at = datetime.now(UTC)
        parent = await session.get(CaseRow, row.case_id)
        parent.updated_at = datetime.now(UTC)

    subject, cand = await request.app.state.subjects.change(subject_id, apply, related=withdraw)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    if cand.get("repeat"):
        return subject
    await audit(request, ws.principal, "subject.reject", subject_id,
                details={"case": case_id, "candidate": candidate_id, "kind": cand["kind"],
                         "legacy_decision": bool(cand.get("legacy_decision"))})  # fmt: skip
    if cand.get("review"):
        await _review_answered(request, ws, subject_id, candidate_id)
    return subject


async def _legacy_items(session: Any, row: SubjectRow, decision: dict[str, Any]) -> list[CaseItemRow]:
    """The case items a confirmation made before 1.156.0 wrote: the finding itself (its value, for this person)
    and the town it gave, which carried no link back to the decision."""
    town_note = f"{row.name}: where {decision.get('label')} says they are"
    found = []
    rows = await session.execute(
        select(CaseItemRow).where(CaseItemRow.case_id == row.case_id, CaseItemRow.kind == "entity")
    )
    for item in rows.scalars():
        data = item.data or {}
        attributes = data.get("attributes") or {}
        if attributes.get("subject") != row.id or attributes.get("candidate"):
            continue  # another person's, or written with a decision link (handled by id)
        if (data.get("value") == decision["value"] and data.get("type") != "location") or (
            data.get("type") == "location" and item.body == town_note
        ):
            found.append(item)
    return found


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/reopen")
async def reopen_candidate(case_id: str, subject_id: str, candidate_id: str, request: Request,
                           ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Undo a rejection (a confirmed detail is removed from the known details by editing them)."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, data: dict[str, Any]) -> bool | None:
        cand = data["candidates"].get(candidate_id)
        if cand is None:
            return None
        if cand.get("status") != "rejected":
            return False
        cand["status"] = "open"
        cand.pop("decision_id", None)
        cand.pop("decision_place_id", None)
        cand.pop("legacy_decision", None)
        data["rejected"] = [k for k in data.get("rejected") or [] if k != cand["key"]]
        S.rescore(data["candidates"], data.get("known") or {})
        return True

    subject, done = await request.app.state.subjects.change(subject_id, apply)
    if done is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    if not done:
        raise HTTPException(status_code=409, detail="Only a rejected candidate can be reopened")
    await audit(
        request, ws.principal, "subject.reopen", subject_id, details={"case": case_id, "candidate": candidate_id}
    )
    return subject


def _now() -> str:
    return datetime.now(UTC).isoformat()


# ---------------------------------------------------------------------------- timeline, associates, AI dossier
_dossier_limiter = SlidingWindowLimiter(limit=6, window=60, name="subject_dossier")
_read_limiter = SlidingWindowLimiter(limit=10, window=60, name="subject_read_account")
_breach_limiter = SlidingWindowLimiter(limit=10, window=60, name="subject_breaches")
_reveal_limiter = SlidingWindowLimiter(limit=6, window=300, name="breach_reveal")


class SubjectOptions(BaseModel):
    capture_likely: bool | None = Field(
        default=None, description="After each search, preserve the pages of new likely candidates (up to 10)"
    )
    auto_search_found: bool | None = Field(
        default=None,
        description="On confirming something, add the email addresses, phone numbers, usernames and accounts it "
        "shows (up to 5) to the known details and search them, without ticking them first",
    )
    review_all: bool | None = Field(
        default=None,
        description="Ask a second analyst to review every finding marked theirs, not only the consequential ones",
    )


@router.put("/cases/{case_id}/subjects/{subject_id}/options")
async def set_subject_options(case_id: str, subject_id: str, body: SubjectOptions, request: Request,
                              ws: WorkspaceContext = ANALYST):  # fmt: skip
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, data: dict[str, Any]) -> None:
        data["options"] = {**(data.get("options") or {}), **body.model_dump(exclude_none=True)}

    updated, _ = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.options", subject_id,
                details={"case": case_id, **body.model_dump(exclude_none=True)})  # fmt: skip
    return updated


@router.get("/cases/{case_id}/subjects/{subject_id}/timeline")
async def subject_timeline(case_id: str, subject_id: str, request: Request, include_open: bool = False,
                           ws: WorkspaceContext = VIEWER):  # fmt: skip
    """The person's online life from confirmed findings (and open candidates, if asked), and where
    confirmed findings contradict each other."""
    await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    await audit(request, ws.principal, "subject.view_timeline", subject_id, details={"case": case_id})
    return {
        "events": S.timeline(data, include_open=include_open),
        "contradictions": S.contradictions(data),
        "activity": S.activity(data),
    }


@router.get("/cases/{case_id}/subjects/{subject_id}/associates")
async def subject_associates(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """Other people connected to the person through confirmed findings. They are listed, not researched."""
    await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    await audit(request, ws.principal, "subject.view_associates", subject_id, details={"case": case_id})
    return {"associates": S.associates(data),
            "note": "Other people, connected through confirmed findings. They are not the subject of this research: "
                    "look into one only with its own legitimate purpose."}  # fmt: skip


class DossierRequest(BaseModel):
    ai_acknowledged: bool = Field(
        description="Confirms this person's material may be sent to Anthropic for the dossier"
    )


@router.post("/cases/{case_id}/subjects/{subject_id}/dossier")
async def subject_dossier(case_id: str, subject_id: str, body: DossierRequest, request: Request,
                          ws: WorkspaceContext = ANALYST):  # fmt: skip
    """An AI-written dossier on the person: established facts, likely ones, conflicts, gaps and next steps,
    every line citing the known details, confirmed findings or open candidates it rests on."""
    from argus.accounts import ai_billing
    from argus.accounts.connect_client import ai_access
    from argus.intel.analyst import AnalystError

    case, subject = await _subject(request, ws, case_id, subject_id)
    if not body.ai_acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that this person's material may be sent to Anthropic "
                                                    "for the dossier")  # fmt: skip
    if ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst is not set up (an Argus account or your own "
                                                    "Claude key is needed)")  # fmt: skip
    if not await _dossier_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many dossiers at once; try again in a minute")
    data = await request.app.state.subjects.data(subject_id) or {}
    if not any(c.get("status") == "confirmed" for c in (data.get("candidates") or {}).values()) and not any(
        (data.get("known") or {}).get(k) for k in S.LISTS
    ):
        raise HTTPException(status_code=422, detail="Nothing is known or confirmed about this person yet")
    material, sources = S.dossier_material(subject["name"], data)
    details = {"case": case_id, "via": ai_access(), "characters": len(material),
               "anonymous_case": case["opsec_mode"] == "anonymous"}  # fmt: skip
    await ai_gate(request, ws, f"dossier:{subject_id}",
                           f"Send what is known about {subject['name'][:80]} to the AI analyst for a dossier")  # fmt: skip
    try:
        answer = await ai_billing.run(request.app, ws.id, "dossier", material, by=ws.principal.name)
    except AnalystError as exc:
        await audit(request, ws.principal, "subject.dossier", subject_id, outcome="failure",
                    details={**details, "error": exc.detail[:200]})  # fmt: skip
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    dossier = {"result": S.check_dossier(answer["output"], sources), "model": answer.get("model"),
               "via": answer.get("via"), "credits": answer.get("credits"), "by": ws.principal.name,
               "generated_at": _now(), "revision": S.dossier_revision(material, sources)}  # fmt: skip

    def keep(row: SubjectRow, d: dict[str, Any]) -> None:
        if S.dossier_revision(*S.dossier_material(row.name, d)) != dossier["revision"]:
            raise HTTPException(status_code=409, detail="Evidence changed while drafting. Generate a new dossier.")
        d["dossier"] = dossier

    await request.app.state.subjects.change(subject_id, keep)
    await audit(request, ws.principal, "subject.dossier", subject_id, details={**details, "model": answer.get("model")})
    return dossier


@router.get("/cases/{case_id}/subjects/{subject_id}/dossier")
async def get_subject_dossier(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    _, subject = await _subject(request, ws, case_id, subject_id)
    await audit(request, ws.principal, "subject.view_dossier", subject_id, details={"case": case_id})
    data = await request.app.state.subjects.data(subject_id) or {}
    dossier = data.get("dossier")
    if not dossier:
        return None
    revision = S.dossier_revision(*S.dossier_material(subject["name"], data))
    return {**dossier, "stale": dossier.get("revision") != revision, "result": S.classify_dossier(dossier["result"])}


@router.get("/cases/{case_id}/subjects/{subject_id}/graph")
async def subject_graph(case_id: str, subject_id: str, request: Request, include_rejected: bool = False,
                        ws: WorkspaceContext = VIEWER):  # fmt: skip
    """The person's network: what is known, the candidates found from it, links between candidates, shared
    websites, and connected people."""
    _, subject = await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    await audit(request, ws.principal, "subject.view_graph", subject_id, details={"case": case_id})
    graph = S.graph(subject["name"], data, include_rejected=include_rejected)
    from argus.api.import_routes import case_import_analyses
    from argus.intel.imports import phone_key

    tags = (f"known about {subject['name']}", f"confirmed for {subject['name']}")
    for capture, result in await case_import_analyses(request.app, case_id):
        for party in result["in_case"]:
            if not any(m["where"] in tags for m in party["in_case"]):
                continue
            node_id = f"imp:{capture['id']}:{party['identifier']}"
            graph["nodes"].append({"id": node_id, "label": f"{party['identifier']}: {party['count']} in "
                                   f"{capture['data_import']['filename']}", "type": "import", "status": "import"})  # fmt: skip
            target = next((n["id"] for n in graph["nodes"] if n.get("status") == "known" and
                           phone_key(n["label"]) and phone_key(n["label"]) == phone_key(party["identifier"])), "person")  # fmt: skip
            graph["edges"].append({"source": target, "target": node_id, "label": capture["data_import"]["label"],
                                   "kind": "import"})  # fmt: skip
    return graph


@router.get("/cases/{case_id}/subjects/{subject_id}/clusters")
async def subject_clusters(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """Groups of candidates that share a picture, links, a website, a name, bio wording or an address."""
    await _subject(request, ws, case_id, subject_id)
    await audit(request, ws.principal, "subject.view_groups", subject_id, details={"case": case_id})
    return {"groups": S.clusters(await request.app.state.subjects.data(subject_id) or {})}


# ---------------------------------------------------------------------------- breach intelligence
def _breach_identifiers(data: dict[str, Any]) -> list[tuple[str, str]]:
    """The subject's email, username and phone identifiers (known and confirmed) to look up."""
    known = data.get("known") or {}
    out: list[tuple[str, str]] = []
    for field, kind in (("emails", "email"), ("usernames", "username"), ("phones", "phone")):
        out.extend((str(value), kind) for value in known.get(field) or [])
    out.extend(
        (str(c["value"]), c["kind"])
        for c in (data.get("candidates") or {}).values()
        if c.get("status") == "confirmed" and c.get("kind") in ("email", "username", "phone")
    )
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for value, kind in out:
        key = f"{kind}:{value.lower()}"
        if value.strip() and key not in seen:
            seen.add(key)
            unique.append((value, kind))
    return unique


def _candidate_identifier(cand: dict[str, Any]) -> str:
    if cand.get("kind") == "profile":
        return (S.handle_from_url(cand["value"]) or "").lower()
    return str(cand.get("value") or "").lower()


@router.post("/cases/{case_id}/subjects/{subject_id}/breaches")
async def run_breaches(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """Look up the person's identifiers in data breaches: masked passwords and one-way hashes only, never
    plaintext. Needs a breach provider configured. A reused password raises matching candidates' scores."""
    from argus.intel import breaches as B
    from argus.intel.breach_lookup import fetch_exposures

    case, _subj = await _subject(request, ws, case_id, subject_id)
    _open(case)
    settings = request.app.state.settings
    if settings.breach_provider == "none":
        raise HTTPException(status_code=409, detail="No breach provider is configured (set ARGUS_BREACH_PROVIDER)")
    if not await _breach_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many breach look-ups at once; try again in a minute")
    route = route_for(settings, case, None)
    data = await request.app.state.subjects.data(subject_id) or {}
    identifiers = _breach_identifiers(data)[: settings.breach_lookups_max]
    found: list[dict[str, Any]] = []
    for value, kind in identifiers:
        found += await fetch_exposures(settings, value, kind, route)
    known_idents = {v.lower() for v, _ in identifiers}
    learned: list[str] = []

    def apply(row: SubjectRow, d: dict[str, Any]) -> None:
        d["breaches"] = found
        for cand in d["candidates"].values():
            if cand.get("status") != "open" or cand.get("kind") not in ("email", "username", "profile"):
                continue
            ident = _candidate_identifier(cand)
            shared = B.shared_with(found, ident, known_idents) if ident else []
            if shared:
                cand["breach_reuse"] = shared  # rescore() counts it (S.breach_reasons)
                learned.append(cand["id"])
        S.rescore(d["candidates"], d.get("known") or {})

    await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.breaches", subject_id,
                details={"case": case_id, "identifiers": len(identifiers), "exposures": len(found),
                         "provider": settings.breach_provider, "authorization": case.get("authorization") or ""})  # fmt: skip
    return {"summary": B.summary(found), "scored": len(set(learned))}


@router.get("/cases/{case_id}/subjects/{subject_id}/breaches")
async def get_breaches(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The person's breach exposures (masked; no plaintext) and shared-password reuse."""
    from argus.intel import breaches as B

    await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    found = data.get("breaches") or []
    await audit(request, ws.principal, "subject.view_breaches", subject_id, details={"case": case_id})
    return {"exposures": found, "summary": B.summary(found)}


class RevealRequest(BaseModel):
    identifier: str = Field(max_length=200)
    breach: str = Field(max_length=200)
    hash: str = Field(max_length=128, description="The password_sha256 of the exposure to reveal")
    reason: str = Field(max_length=500, description="Why this plaintext is needed (recorded)")


@router.post("/cases/{case_id}/subjects/{subject_id}/breaches/reveal")
async def reveal_password(case_id: str, subject_id: str, body: RevealRequest, request: Request,
                          ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Reveal one leaked password in clear. Guarded: the case must record its legal authorisation, the
    reason is logged, a second administrator approves it (if the workspace protects it), and it is
    audited. The plaintext is re-fetched live and never stored."""
    from argus.intel.breach_lookup import reveal_one

    case, _subj = await _subject(request, ws, case_id, subject_id)
    settings = request.app.state.settings
    if settings.breach_provider != "custom":
        raise HTTPException(status_code=409, detail="Only a custom breach provider can reveal passwords")
    if not (case.get("authorization") or "").strip():
        raise HTTPException(status_code=409, detail="Record the case's legal authorisation before revealing a password")
    if not body.reason.strip():
        raise HTTPException(status_code=422, detail="Give the reason this plaintext is needed")
    data = await request.app.state.subjects.data(subject_id) or {}
    match = next((e for e in data.get("breaches") or []
                  if e.get("password_sha256") == body.hash and e["identifier"] == body.identifier.lower()), None)  # fmt: skip
    if match is None:
        raise HTTPException(status_code=404, detail="That exposure is not on this person")
    if not await _reveal_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many password reveals; try again shortly")
    await require_approval(request, ws, "breach.reveal", f"{subject_id}:{body.hash[:12]}",
                           f"Reveal a leaked password for {body.identifier}")  # fmt: skip
    route = route_for(settings, case, None)
    revealed = await reveal_one(settings, body.identifier, match["kind"], body.breach, body.hash, route)
    await audit(request, ws.principal, "breach.reveal", subject_id,
                details={"case": case_id, "identifier": body.identifier, "breach": body.breach,
                         "reason": body.reason[:500], "found": revealed is not None,
                         "authorization": case.get("authorization")})  # fmt: skip
    if revealed is None:
        raise HTTPException(status_code=404, detail="The provider no longer returns that password")
    return {"identifier": revealed["identifier"], "breach": revealed["breach"], "password": revealed["password"],
            "warning": "A leaked password. Never use it to sign in; this reveal was recorded."}  # fmt: skip


# ---------------------------------------------------------------------------- one-box investigate
_investigate_limiter = SlidingWindowLimiter(limit=10, window=60, name="investigate")


class InvestigateRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=300, description="A name, username, email, phone or profile link")
    name: str = Field(default="", max_length=300, description="How to refer to the person (defaults to the identifier)")
    purpose: str = Field(min_length=10, max_length=500, description="The legitimate purpose of the investigation")
    authorization: str = Field(
        default="", max_length=300, description="The legal authorisation (warrant, order, ticket)"
    )
    lawful_basis: str = Field(default="", max_length=32, description="The lawful basis (see POST /api/cases)")
    rounds: int = Field(default=2, ge=1, le=3)
    confirmed: bool = Field(description="Confirms there is a legitimate purpose and the person is not a child")


def _known_field(identifier: str) -> tuple[str, str]:
    """(the known-details field, the tidied value) for a typed identifier."""
    from argus.cli.console import detect_target_type

    text = identifier.strip()
    if text.startswith(("http://", "https://")) or S.handle_from_url(text):
        return "profiles", text
    kind = detect_target_type(text)
    mapping = {EntityType.EMAIL: "emails", EntityType.PHONE: "phones", EntityType.DOMAIN: "websites",
               EntityType.USERNAME: "usernames"}  # fmt: skip
    if kind in mapping:
        return mapping[kind], text
    return ("names" if " " in text else "usernames"), text


@router.post("/investigate", status_code=201)
async def investigate(body: InvestigateRequest, request: Request, ws: WorkspaceContext = ANALYST):
    """One box: open a case, add the person with the typed identifier, and start a full search from it.
    Returns the case and person to follow. Confirm candidates yourself; the AI dossier is a draft."""
    from argus.api.case_routes import _safety

    if not body.confirmed:
        raise HTTPException(
            status_code=422, detail="Confirm there is a legitimate purpose and the person is not a child"
        )
    settings = request.app.state.settings
    if settings.require_case_authorization and not body.authorization.strip():
        raise HTTPException(status_code=422, detail="Give the legal authorisation for this investigation")
    if not await _investigate_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many investigations at once; try again in a minute")
    field, value = _known_field(body.identifier)
    name = body.name.strip() or (value if field == "names" else body.identifier.strip())
    try:
        known = S.clean_known({field: [value]})
    except S.KnownDetailsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    egress = _safety(request, "", "standard")
    basis = body.lawful_basis.strip()
    _check_basis(basis, body.authorization)
    await _basis(request, ws, {"lawful_basis": basis}, for_people=True)
    case = await request.app.state.cases.create(
        workspace_id=ws.id, by=ws.principal.name, title=f"Investigation: {name}"[:200], purpose=body.purpose.strip(),
        egress=egress, authorization=body.authorization.strip() or None, lawful_basis=basis or None,
    )  # fmt: skip
    await audit(request, ws.principal, "case.create", case["id"],
                details={"title": case["title"], "purpose": case["purpose"], "via": "investigate",
                         "authorization": case["authorization"]})  # fmt: skip
    subject = await request.app.state.subjects.create(workspace_id=ws.id, case_id=case["id"], name=name,
                                                      known=known, by=ws.principal.name)  # fmt: skip
    await audit(request, ws.principal, "subject.create", subject["id"],
                details={"case": case["id"], "via": "investigate", "field": field, "purpose": case["purpose"]})  # fmt: skip
    # The case and person now exist. If the search cannot start (scan rate limit, a private-network website,
    # an anonymous case without its route), say so but still hand back the case: failing the whole request
    # would leave an orphaned case, and a retry would create a duplicate.
    try:
        started = await start(request.app, case, subject, ws.principal, ws.id, rounds=body.rounds, fresh=False,
                              reason="investigate", request=request)  # fmt: skip
        problem = None
    except HTTPException as exc:
        started, problem = subject, str(exc.detail)
    return {"case_id": case["id"], "subject_id": subject["id"], "field": field, "name": name, "subject": started,
            "started": problem is None, "problem": problem}  # fmt: skip


# ---------------------------------------------------------------------------- challenging a finding
_challenge_limiter = SlidingWindowLimiter(limit=10, window=60, name="subject_challenge")


class ChallengeRequest(BaseModel):
    namesakes: bool = Field(default=False, description="Also count other accounts on the same site under the name "
                                                       "(one web search)")  # fmt: skip
    save: bool = Field(default=True, description="Keep the answer as a note in the case")


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/challenge")
async def challenge_candidate(case_id: str, subject_id: str, candidate_id: str, body: ChallengeRequest,
                              request: Request, ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Look for the evidence that would show a finding is wrong: what it rests on (scored without it), what
    contradicts it (known details, the other confirmed findings, its own timeline), how many namesakes it
    could be, and the tests that would settle it."""
    from argus.accounts.connect_client import available, lookup
    from argus.accounts.connectors import ConnectError
    from argus.intel import disconfirm
    from argus.intel.account_watch import client

    case, subject = await _subject(request, ws, case_id, subject_id)
    if body.save:
        _open(case)
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(candidate_id)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    if cand.get("status") == "rejected":
        raise HTTPException(status_code=409, detail="It is already marked not theirs")
    if not await _challenge_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many challenges at once; try again in a minute")
    found = None
    query = disconfirm.namesake_query(cand, data.get("known") or {}) if body.namesakes else None
    if body.namesakes and query is None:
        raise HTTPException(status_code=422, detail="Namesakes are counted for accounts, when a name is known")
    if query:
        if not available("web_search"):
            raise HTTPException(status_code=409, detail="Counting namesakes needs a search engine key (owner console)")
        route = route_for(request.app.state.settings, case, None)
        try:
            async with client(request.app.state.settings, route) as http:
                answer = await lookup(http, "web_search", "web", {"q": query})
        except ConnectError as exc:
            raise HTTPException(status_code=exc.status if exc.status in (402, 409, 429) else 502,
                                detail=exc.detail) from exc  # fmt: skip
        found = disconfirm.namesakes(query, (answer.get("web") or {}).get("results") or [], cand)
    result = disconfirm.challenge(cand, data, found)
    now = datetime.now(UTC)
    result["at"] = now.isoformat()
    if body.save:
        title, text = disconfirm.as_note(result, subject["name"], now.date())
        item = await request.app.state.cases.add_item(
            case_id, by=ws.principal.name, kind="note", title=title, body=text,
            data={"challenge": {k: result[k] for k in ("candidate", "verdict", "basis", "against", "weak")}
                  | {"subject": subject_id}},
        )  # fmt: skip
        result["item_id"] = item["id"]

    def apply(row: SubjectRow, d: dict[str, Any]) -> None:
        latest = d["candidates"].get(candidate_id)
        if latest is not None:
            latest["challenge"] = {"at": result["at"], "by": ws.principal.name, "verdict": result["verdict"],
                                   "summary": result["summary"], "against": len(result["against"]),
                                   "weak": len(result["weak"]), "item_id": result.get("item_id"),
                                   "namesakes": found["count"] if found else (latest.get("challenge") or {}).get("namesakes")}  # fmt: skip

    await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.challenge", subject_id,
                details={"case": case_id, "candidate": candidate_id, "verdict": result["verdict"],
                         "against": len(result["against"]), "namesakes": bool(query)})  # fmt: skip
    return result


# ---------------------------------------------------------------------------- competing identity hypotheses
class HypothesesRequest(BaseModel):
    other: str | None = Field(default=None, max_length=200, description="Who the namesake is, if known "
                                                                       "(\"Jane Doe, the Bristol nurse\"); \"\" clears it")  # fmt: skip
    save: bool = Field(default=False, description="Keep the weighing as a note in the case")


class HypothesisEvidence(BaseModel):
    text: str = Field(min_length=3, max_length=500, description="What the evidence is")
    supports: str = Field(description="same, namesake or unresolved")
    strength: str = Field(default="moderate", description="strong, moderate or weak")
    source: str = Field(default="", max_length=2000, description="A web address, or an item or evidence id in the case")
    reliability: str = Field(default="", max_length=1, description="How reliable its source is, A to F (optional)")


async def _hypotheses(request: Request, ws: WorkspaceContext, case_id: str, subject_id: str, candidate_id: str,
                      change: Any = None) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:  # fmt: skip
    """The case, the subject and the candidate (after ``change``, applied to its stored hypotheses)."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    if change is not None:
        _open(case)
        missing: list[bool] = []

        def apply(row: SubjectRow, d: dict[str, Any]) -> None:
            cand = (d.get("candidates") or {}).get(candidate_id)
            if cand is None:
                missing.append(True)
                return
            change(cand.setdefault("hypotheses", {}))

        await request.app.state.subjects.change(subject_id, apply)
        if missing:
            raise HTTPException(status_code=404, detail="Candidate not found")
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(candidate_id)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    return case, subject, data


def _weighed(data: dict[str, Any], candidate_id: str, person: str) -> dict[str, Any]:
    """The hypotheses for a finding, with the next checks ranked by what they could resolve."""
    from argus.intel import hypotheses, next_checks

    cand = data["candidates"][candidate_id]
    result = hypotheses.weigh(cand, data, person)
    return {**result, "checks": next_checks.rank(cand, data, result)}


@router.get("/cases/{case_id}/subjects/{subject_id}/next-checks")
async def subject_next_checks(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The findings about a person still in question (marked theirs but not shown to be, or still to review),
    each with the checks that could settle it, ranked by what they could resolve and then by cost; and the
    best checks overall. Nothing is fetched: the analyst chooses what to run."""
    from argus.intel import next_checks

    _, subject = await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    return next_checks.questions(data, subject["name"])


async def _keep_leading(request: Request, ws: WorkspaceContext, case_id: str, subject_id: str, candidate_id: str,
                        result: dict[str, Any]) -> None:  # fmt: skip
    """Keep which possibility leads on the finding, shown next to it."""
    last = {"leading": result["leading"], "why": result["why"], "at": datetime.now(UTC).isoformat(),
            "by": ws.principal.name, "item_id": result.get("item_id")}  # fmt: skip
    await _hypotheses(request, ws, case_id, subject_id, candidate_id, lambda h: h.update(last=last))


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses")
async def weigh_hypotheses(case_id: str, subject_id: str, candidate_id: str, body: HypothesesRequest,
                           request: Request, ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Weigh a finding against three possibilities, kept side by side: it is the person's, a namesake's, or
    can't be told yet. Each piece of evidence says which it supports and which it weakens, and what is still
    missing to tell the person from a namesake is listed."""
    from argus.intel import hypotheses as H

    other = None if body.other is None else " ".join(body.other.split())
    case, subject, data = await _hypotheses(
        request, ws, case_id, subject_id, candidate_id,
        (lambda h: h.update(other=other)) if other is not None else None,
    )  # fmt: skip
    if body.save:
        _open(case)
    result = _weighed(data, candidate_id, subject["name"])
    now = datetime.now(UTC)
    if body.save:
        title, text = H.as_note(result, now.date())
        item = await request.app.state.cases.add_item(
            case_id, by=ws.principal.name, kind="note", title=title, body=text,
            data={"hypotheses": {"subject": subject_id, "candidate": candidate_id, "leading": result["leading"],
                                 "weights": result["weights"], "missing": [m["what"] for m in result["missing"]]}},
        )  # fmt: skip
        result["item_id"] = item["id"]
    if case["status"] == "open":
        await _keep_leading(request, ws, case_id, subject_id, candidate_id, result)
    await audit(request, ws.principal, "subject.hypotheses", subject_id,
                details={"case": case_id, "candidate": candidate_id, "leading": result["leading"],
                         "saved": body.save})  # fmt: skip
    return result


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses/evidence", status_code=201)
async def add_hypothesis_evidence(case_id: str, subject_id: str, candidate_id: str, body: HypothesisEvidence,
                                  request: Request, ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Add evidence of the analyst's own (a register entry, a document, a conversation) for one possibility."""
    from argus.intel import hypotheses as H

    try:
        item = H.new_evidence(body.text, body.supports, body.strength, body.source, by=ws.principal.name,
                              at=datetime.now(UTC).isoformat(), eid=f"hx_{secrets.token_hex(6)}",
                              reliability=body.reliability)  # fmt: skip
    except H.EvidenceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    full: list[bool] = []

    def add(h: dict[str, Any]) -> None:
        items = h.setdefault("evidence", [])
        if len(items) >= H.MAX_EVIDENCE:
            full.append(True)
            return
        items.append(item)

    _, subject, data = await _hypotheses(request, ws, case_id, subject_id, candidate_id, add)
    if full:
        raise HTTPException(status_code=409, detail=f"At most {H.MAX_EVIDENCE} pieces of evidence per finding")
    await audit(request, ws.principal, "subject.hypothesis_evidence", subject_id,
                details={"case": case_id, "candidate": candidate_id, "supports": item["supports"],
                         "strength": item["strength"], "action": "add"})  # fmt: skip
    result = _weighed(data, candidate_id, subject["name"])
    await _keep_leading(request, ws, case_id, subject_id, candidate_id, result)
    return {**result, "added": item["id"]}


@router.delete("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses/evidence/{evidence_id}")
async def remove_hypothesis_evidence(case_id: str, subject_id: str, candidate_id: str, evidence_id: str,
                                     request: Request, ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Take back a piece of the analyst's own evidence."""

    gone: list[bool] = []

    def drop(h: dict[str, Any]) -> None:
        before = h.get("evidence") or []
        h["evidence"] = [e for e in before if e["id"] != evidence_id]
        gone.append(len(h["evidence"]) < len(before))

    _, subject, data = await _hypotheses(request, ws, case_id, subject_id, candidate_id, drop)
    if not any(gone):
        raise HTTPException(status_code=404, detail="Evidence not found")
    await audit(request, ws.principal, "subject.hypothesis_evidence", subject_id,
                details={"case": case_id, "candidate": candidate_id, "evidence": evidence_id, "action": "remove"})  # fmt: skip
    result = _weighed(data, candidate_id, subject["name"])
    await _keep_leading(request, ws, case_id, subject_id, candidate_id, result)
    return result


# ---------------------------------------------------------------------------- names in other scripts and spellings
@router.post("/cases/{case_id}/subjects/{subject_id}/name-variants")
async def name_variants(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """The known names in other scripts and spellings (Дмитрий Иванов, Dmitrii Ivanov, Dmitri Ivanoff...),
    offered as suggestions to tick: what is ticked is added to the known names and searched."""
    from argus.intel import transliterate

    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, data: dict[str, Any]) -> int:
        known = data.get("known") or {}
        dismissed = set(data.get("dismissed_suggestions") or [])
        pending = {x["id"] for x in data.get("suggestions") or []}
        new = []
        for name in known.get("names") or []:
            for v in transliterate.variants(name):
                sid = "s_" + hashlib.sha256(f"variant|names|{v['value'].casefold()}".encode()).hexdigest()[:12]
                if sid in dismissed or sid in pending or S._known_has(known, "names", v["value"]):
                    continue
                pending.add(sid)
                new.append({"id": sid, "field": "names", "label": S.SUGGESTION_LABELS["names"], "value": v["value"],
                            "why": v["how"], "via": "variants", "confidence": v["confidence"],
                            "from": f"the known name {name}", "candidate": None, "status": "pending"})  # fmt: skip
        data["suggestions"] = [*(data.get("suggestions") or []), *new][-60:]
        return len(new)

    subject, added = await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.name_variants", subject_id, details={"case": case_id, "added": added})
    return {**subject, "variants_added": added}


# ---------------------------------------------------------------------------- a second analyst's review
class ReviewAsk(BaseModel):
    note: str = Field(default="", max_length=500, description="Why a review is wanted")


class ReviewVerdict(BaseModel):
    verdict: str = Field(description="theirs, not_theirs or cannot_tell")
    reasons: str = Field(min_length=1, max_length=R.MAX_REASONS, description="What in the evidence decided it")


async def _review_alert(request: Request, ws: WorkspaceContext, case: dict[str, Any], subject: dict[str, Any],
                        cand: dict[str, Any], headline: str) -> None:  # fmt: skip
    """Tell the workspace a review is awaited, so another analyst picks it up. With nobody else who could, there
    is no alert: the finding keeps its state, and is listed under the case's second reviews."""
    review = cand.get("review") or {}
    try:
        if not await review_alerts.someone_can_review(request.app, ws.id, case, cand):
            return
        await request.app.state.monitors.create_alert(
            monitor_id=None, investigation_id="", previous_investigation_id="", target=str(cand.get("label"))[:300],
            severity="medium" if review.get("state") == "disputed" else "low",
            headline=f"{headline}: {cand.get('label')} as {subject['name']}'s, in {case['title']}"[:300],
            summary={"review_request": {"case": case["id"], "subject": subject["id"], "candidate": cand["id"],
                                        "state": review.get("state"),
                                        "reasons": [r["why"] for r in review.get("reasons") or []]}},
            workspace_id=ws.id, public_url=request.app.state.settings.public_url,
        )  # fmt: skip
    except Exception:  # the review stands even if the notification fails
        logger.exception("Notifying the review of %s failed", cand.get("id"))


async def _review_answered(request: Request, ws: WorkspaceContext, subject_id: str, candidate_id: str) -> None:
    """The review was given, or the attribution withdrawn: the alert asking for it is done with."""
    try:
        await review_alerts.close_for(request.app, ws.id, candidate_id, subject_id)
    except Exception:  # the decision stands; the hourly sweep closes the alert
        logger.exception("Closing the review alert of %s failed", candidate_id)


@router.get("/cases/{case_id}/reviews")
async def case_reviews(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """Every finding in the case marked theirs that is under review or has been reviewed: what is awaited
    first, with whether the caller may review it."""
    await _case(request, ws, case_id)
    who = R.ref(ws.principal.key_id)
    rows = []
    repo = request.app.state.subjects
    for s in await repo.for_case(case_id):
        data = await repo.data(s["id"]) or {}
        for cand in (data.get("candidates") or {}).values():
            if cand.get("status") != "confirmed" or not cand.get("review"):
                continue
            ok, why = R.can_review(cand, who, ws.principal.name)
            rows.append({"subject": s["id"], "person": s["name"], "candidate": cand["id"], "label": cand.get("label"),
                         "url": cand.get("url"), "marked_by": cand.get("decided_by"), "can_review": ok,
                         "why_not": why, **(R.summary(cand) or {})})  # fmt: skip
    order = {"disputed": 0, "pending": 1}
    rows.sort(key=lambda r: (order.get(r["state"], 2), not r["can_review"], r["person"], str(r["label"])))
    return {"reviews": rows, "awaiting": sum(1 for r in rows if r["state"] in R.OPEN),
            "yours": sum(1 for r in rows if r["can_review"])}  # fmt: skip


class GradeBody(BaseModel):
    reliability: str = Field(min_length=1, max_length=1, description="Source reliability, A to F")
    credibility: str = Field(min_length=1, max_length=1, description="Credibility that it is theirs, 1 to 6")
    why: str = Field(min_length=1, max_length=500, description="Why this grade")


@router.get("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading")
async def get_grading(case_id: str, subject_id: str, candidate_id: str, request: Request,
                      ws: WorkspaceContext = VIEWER):  # fmt: skip
    """A finding's grade: how reliable its source is (A to F) and how credible it is that it is theirs (1 to 6),
    as Argus suggests it and as the analyst set it."""
    from argus.intel import grading as G

    _, subject = await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(candidate_id)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    return {
        **G.grade(cand, data, subject["name"]),
        "scales": {"reliability": G.RELIABILITY, "credibility": G.CREDIBILITY},
    }


async def _set_grading(request: Request, ws: WorkspaceContext, case_id: str, subject_id: str, candidate_id: str,
                       own: dict[str, Any] | None) -> dict[str, Any]:  # fmt: skip
    from argus.intel import grading as G

    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    before: list[str] = []

    def apply(row: SubjectRow, data: dict[str, Any]) -> dict[str, Any] | None:
        cand = data["candidates"].get(candidate_id)
        if cand is None:
            return None
        before.append(G.grade(cand, data, row.name)["code"])
        if own is None:
            cand.pop("grading", None)
        else:
            cand["grading"] = own
        return G.grade(cand, data, row.name)

    _, graded = await request.app.state.subjects.change(subject_id, apply)
    if graded is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    await audit(request, ws.principal, "subject.grading", subject_id,
                details={"case": case_id, "candidate": candidate_id, "from": before[0], "to": graded["code"],
                         "action": "clear" if own is None else "set"})  # fmt: skip
    return graded


@router.put("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading")
async def set_grading(case_id: str, subject_id: str, candidate_id: str, body: GradeBody, request: Request,
                      ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Set the analyst's own grade for a finding, with the reason. It is what reports show."""
    from argus.intel import grading as G

    try:
        own = G.own_grade(body.reliability, body.credibility, body.why, by=ws.principal.name, at=_now())
    except G.GradingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await _set_grading(request, ws, case_id, subject_id, candidate_id, own)


@router.delete("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading")
async def clear_grading(case_id: str, subject_id: str, candidate_id: str, request: Request,
                        ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Go back to the grade Argus suggests."""
    return await _set_grading(request, ws, case_id, subject_id, candidate_id, None)


@router.get("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review")
async def get_review(case_id: str, subject_id: str, candidate_id: str, request: Request,
                     ws: WorkspaceContext = VIEWER):  # fmt: skip
    """What a reviewer sees: the finding and its evidence. Blind while the caller can still review it (the first
    analyst's note and the other verdicts are left out); everything once they can't."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(candidate_id)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    out = R.packet(cand, data, subject["name"], who=R.ref(ws.principal.key_id), name=ws.principal.name,
                   allowed=ws.role.rank >= Role.ANALYST.rank)  # fmt: skip
    if (not out["can_review"] and out["state"] in R.OPEN
            and not await review_alerts.someone_can_review(request.app, ws.id, case, cand)):  # fmt: skip
        out["why_not"] += (" Nobody else in this workspace can yet: until another analyst joins and reviews it, "
                           "reports list it as marked theirs by one analyst, not as relied on.")  # fmt: skip
    return out


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review/ask")
async def ask_review(case_id: str, subject_id: str, candidate_id: str, body: ReviewAsk, request: Request,
                     ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Ask a second analyst to review a finding marked theirs."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, data: dict[str, Any]) -> dict[str, Any] | None:
        cand = data["candidates"].get(candidate_id)
        if cand is None:
            return None
        try:
            cand["review"] = R.ask(cand, " ".join(body.note.split()), by=ws.principal.name, at=_now())
        except R.ReviewError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
        return dict(cand)

    _, cand = await request.app.state.subjects.change(subject_id, apply)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    await audit(request, ws.principal, "subject.review_ask", subject_id,
                details={"case": case_id, "candidate": candidate_id})  # fmt: skip
    await _review_alert(request, ws, case, subject, cand, "Second review asked for")
    return R.summary(cand)


@router.post("/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review")
async def review_finding(case_id: str, subject_id: str, candidate_id: str, body: ReviewVerdict, request: Request,
                         ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Give a reviewer's verdict: theirs, not theirs, or can't tell, with the reasons. The analyst who marked it
    theirs can't review it, nor can anyone review it twice. The verdict is kept as a case note."""
    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)
    who = R.ref(ws.principal.key_id)

    def apply(row: SubjectRow, data: dict[str, Any]) -> dict[str, Any] | None:
        cand = data["candidates"].get(candidate_id)
        if cand is None:
            return None
        try:
            R.record(cand, body.verdict, body.reasons, who=who, name=ws.principal.name, at=_now())
        except R.ReviewError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
        cand["review"]["item_id"] = f"item_{secrets.token_hex(8)}"
        return dict(cand)

    async def keep(session: Any, row: SubjectRow, cand: dict[str, Any] | None) -> None:
        if not cand:
            return
        moment = datetime.now(UTC)
        review = cand["review"]
        title, text = R.as_note(cand, row.name, review)
        session.add(CaseItemRow(id=review["item_id"], case_id=row.case_id, kind="note", title=title, body=text[:5000],
                                data={"review": {"subject": row.id, "candidate": candidate_id,
                                                 "state": review["state"], "verdict": body.verdict}},
                                created_by=ws.principal.name, created_at=moment, updated_at=moment))  # fmt: skip
        item = await session.get(CaseItemRow, cand["decision_id"]) if cand.get("decision_id") else None
        if item is not None and item.case_id == row.case_id and item.kind == "entity":
            data = dict(item.data or {})
            data["attributes"] = {**(data.get("attributes") or {}), "review": review["state"]}
            item.data = data
            item.updated_at = moment
        parent = await session.get(CaseRow, row.case_id)
        parent.updated_at = moment

    _, cand = await request.app.state.subjects.change(subject_id, apply, related=keep)
    if cand is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    review = cand["review"]
    await audit(request, ws.principal, "subject.review", subject_id,
                details={"case": case_id, "candidate": candidate_id, "verdict": body.verdict,
                         "state": review["state"], "round": review["reviews"][-1]["round"]})  # fmt: skip
    await _review_answered(request, ws, subject_id, candidate_id)
    if review["state"] == "disputed":
        await _review_alert(request, ws, case, subject, cand, "Finding disputed: a third analyst is needed")
    data = await request.app.state.subjects.data(subject_id) or {}
    return {**R.packet(data["candidates"][candidate_id], data, subject["name"], who=who, name=ws.principal.name),
            "item_id": review["item_id"]}  # fmt: skip


# ---------------------------------------------------------------------------- re-checking confirmed findings
_recheck_limiter = SlidingWindowLimiter(limit=4, window=60, name="subject_recheck")


async def _preserved_text(app: Any, cand: dict[str, Any], captures: list[dict[str, Any]], by: str) -> str | None:
    """The text of the finding's preserved page, if the case holds one (the latest capture of it)."""
    ids = [c["id"] for c in captures if str(c.get("url") or "").rstrip("/") == str(cand.get("url")).rstrip("/")]
    done = (cand.get("capture") or {}).get("evidence_id")
    if done and done in {c["id"] for c in captures}:
        ids.append(done)
    for capture_id in reversed(ids):
        found = await app.state.cases.file(capture_id, "text.txt", by=by, action="compared")
        if found:
            return found[1].decode("utf-8", errors="replace")
    return None


async def recheck_subject(app: Any, case: dict[str, Any], subject_id: str, principal: Principal,
                          workspace_id: str) -> dict[str, Any]:  # fmt: skip
    """Read every finding marked theirs again, through the case's route, and compare it with what was confirmed.
    A material change reopens its second review, and the page as it is now is preserved too. The records kept
    leads rest on are read again too."""
    from argus.intel import account_watch, recheck
    from argus.intel import leads as L
    from argus.modules.identity.username_hunter import get_platforms

    data = await app.state.subjects.data(subject_id) or {}
    subject = await app.state.subjects.get(subject_id)
    cands = [c for c in (data.get("candidates") or {}).values() if recheck.checkable(c)][: recheck.MAX_FINDINGS]
    kept_leads = _kept_leads(data)[: L.MAX_RECHECK]
    if (not cands and not kept_leads) or subject is None:
        return {"checked": 0, "results": {}, "reopened": [], "summary": "Nothing marked theirs to re-check"}
    route = route_for(app.state.settings, case, None)
    names = list((data.get("known") or {}).get("names") or []) or [subject["name"]]
    captures = await app.state.cases.captures(case["id"])
    results: dict[str, dict[str, Any]] = {}
    async with account_watch.client(app.state.settings, route) as http:
        platforms = get_platforms()
        for cand in cands:
            preserved = await _preserved_text(app, cand, captures, principal.name)
            results[cand["id"]] = await recheck.check(http, cand, preserved=preserved, names=names,
                                                      platforms=platforms, at=_now())  # fmt: skip
        fetch = _lead_fetch(http)
        lead_checks: dict[str, dict[str, Any]] = {}
        for key, lcand, clue, kept in kept_leads:
            excerpt = (((data.get("leads") or {}).get("excerpts") or {}).get(lcand["id"]) or {}).get("text") or ""
            page = ((data.get("leads") or {}).get("pages") or {}).get(lcand["id"])
            lead_checks[key] = await L.recheck(fetch, clue, kept, names=names, data=data, at=_now(),
                                               profile=L.profile_text(lcand, excerpt, page))  # fmt: skip

    def keep(row: SubjectRow, d: dict[str, Any]) -> list[str]:
        reopened = []
        for cid, result in results.items():
            cand = (d.get("candidates") or {}).get(cid)
            if cand is not None and recheck.checkable(cand) and recheck.apply(cand, result):
                reopened.append(cid)
        stored = (d.get("leads") or {}).get("results") or {}
        for key, check in lead_checks.items():
            r = stored.get(key)
            if r is None or not L.keep_recheck(r, check) or not (r.get("kept") or {}).get("evidence"):
                continue
            cand = (d.get("candidates") or {}).get(str(r.get("candidate")))
            if cand is None or cand.get("status") != "confirmed":
                continue
            reason = {"key": "lead_recheck", "why": f"Re-checked {check['at'][:10]}: a record a kept lead rests on no "
                                                    f"longer supports it ({check['detail']})"[:500]}  # fmt: skip
            review = cand.get("review") or {}
            if review.get("state") in R.OPEN:
                if reason not in review["reasons"]:
                    review["reasons"].append(reason)
            elif cand["id"] not in reopened:
                cand["review"] = R.open_review(cand, [reason], by="Argus", at=check["at"])
                reopened.append(cand["id"])
        return reopened

    _, reopened = await app.state.subjects.change(subject_id, keep)
    counts: dict[str, int] = {}
    for r in results.values():
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    lead_counts: dict[str, int] = {}
    for r in lead_checks.values():
        lead_counts[r["state"]] = lead_counts.get(r["state"], 0) + 1
    summary = "Re-checked " + "; ".join(x for x in (
        ", ".join(f"{n} {recheck.STATES[k].lower()}" for k, n in sorted(counts.items())),
        (f"{len(lead_checks)} kept lead{'s' if len(lead_checks) != 1 else ''}: "
         + ", ".join(f"{n} {L.RECHECK_STATES[k].lower()}" for k, n in sorted(lead_counts.items()))) if lead_checks else "",
    ) if x)  # fmt: skip
    changed = [c for c in cands if results[c["id"]]["material"] or results[c["id"]]["state"] == "gone"]
    lead_lines = [f"Lead {clue['value']} ({lcand.get('label')}): {lead_checks[key]['detail']}"
                  for key, lcand, clue, _ in kept_leads if lead_checks[key]["state"] == "changed"]  # fmt: skip
    for cand in changed:
        if results[cand["id"]]["material"]:  # keep the page as it is now, beside the copy confirmed
            task = asyncio.create_task(_capture_confirmed(app, case, subject, cand, principal, workspace_id),
                                       name=f"recapture-{cand['id']}")  # fmt: skip
            CAPTURES.add(task)
            task.add_done_callback(CAPTURES.discard)
    if changed or lead_lines:
        lines = [f"{c.get('label')}: {recheck.STATES[results[c['id']]['state']].lower()}"
                 + (f" ({'; '.join(x['text'] for x in results[c['id']]['changes'])})" if results[c['id']]["changes"] else "")
                 for c in changed] + lead_lines  # fmt: skip
        try:
            await app.state.monitors.create_alert(
                monitor_id=None, investigation_id="", previous_investigation_id="", target=subject["name"],
                severity="medium" if reopened else "low",
                headline=f"Findings about {subject['name']} changed since they were confirmed, in {case['title']}"[:300],
                summary={"recheck": {"case": case["id"], "subject": subject_id, "findings": lines[:20],
                                     "reopened": reopened}},
                workspace_id=workspace_id, public_url=app.state.settings.public_url,
            )  # fmt: skip
        except Exception:  # the result stands even if the notification fails
            logger.exception("Notifying the re-check of %s failed", subject_id)
    try:
        await app.state.audit.record(principal, "subject.recheck", subject_id, "success", None,
                                     {"case": case["id"], "checked": len(results), **counts,
                                      "leads": len(lead_checks), "leads_changed": len(lead_lines),
                                      "reopened": len(reopened)})  # fmt: skip
    except Exception:
        logger.exception("Auditing the re-check of %s failed", subject_id)
    return {"checked": len(results) + len(lead_checks), "counts": counts, "reopened": reopened, "summary": summary,
            "results": {cid: {k: v for k, v in r.items() if k != "now"} for cid, r in results.items()},
            "leads": {k: {x: v for x, v in r.items() if x != "passage"} for k, r in lead_checks.items()},
            "lead_counts": lead_counts}  # fmt: skip


@router.post("/cases/{case_id}/subjects/{subject_id}/recheck")
async def recheck_findings(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """Read every finding marked theirs again and say what changed since it was confirmed: gone, renamed, a
    new picture, other links, different text. A material change reopens the finding's second review. The
    person's weekly watch does this too."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if not await _recheck_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many re-checks at once; try again in a minute")
    return await recheck_subject(request.app, case, subject_id, ws.principal, ws.id)


# ---------------------------------------------------------------------------- leads from a profile
_lead_limiter = SlidingWindowLimiter(limit=12, window=60, name="subject_lead")


class LeadExcerpt(BaseModel):
    candidate: str = Field(min_length=1, max_length=64)
    text: str = Field(
        default="", max_length=5000, description="What the profile says, pasted by the analyst; empty removes it"
    )


class LeadFollow(BaseModel):
    candidate: str = Field(min_length=1, max_length=64)
    clue: str = Field(min_length=1, max_length=64)


class LeadAnswer(BaseModel):
    candidate: str = Field(min_length=1, max_length=64)
    text: str = Field(
        min_length=3,
        max_length=300,
        description="A project, publication or event title, a DOI, an ORCID iD or a website",
    )


class LeadKeep(BaseModel):
    candidate: str = Field(min_length=1, max_length=64)


def _lead_fetch(http: Any) -> Any:
    """Leads' requests through the case's client: a GET, or a POST of JSON; (status, text), 0 when unreadable."""

    async def fetch(url: str, headers: dict[str, str], body: str | None = None) -> tuple[int, str]:
        try:
            call = http.post(url, data=body, headers=headers) if body is not None else \
                http.get(url, headers=headers, allow_redirects=True)  # fmt: skip
            async with call as resp:
                return resp.status, (await resp.text(errors="replace"))[:3_000_000] if resp.status == 200 else ""
        except Exception as exc:  # noqa: BLE001 - any failure to read is reported as unreadable
            logger.info("lead fetch failed for %s: %s", url, type(exc).__name__)
            return 0, ""

    return fetch


def _kept_leads(data: dict[str, Any]) -> list[tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]]:
    """(result key, profile, clue, result) of each lead kept in the case, oldest checked first."""
    out = []
    for key, r in ((data.get("leads") or {}).get("results") or {}).items():
        cand = (data.get("candidates") or {}).get(str(r.get("candidate") or key.split(":")[0]))
        if not r.get("kept") or cand is None:
            continue
        clue = next((c for c in _clues_of(data, cand) if c["id"] == r.get("clue")), None)
        if clue is not None:
            out.append((key, cand, clue, r))
    out.sort(key=lambda x: str((x[3].get("recheck") or {}).get("at") or ""))
    return out


def _lead_profiles(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Profiles marked theirs (or given as known), as starting documents."""
    return [c for c in (data.get("candidates") or {}).values()
            if c.get("status") == "confirmed" and c.get("kind") in ("profile", "page", "username") and c.get("url")]  # fmt: skip


def _clues_of(data: dict[str, Any], cand: dict[str, Any]) -> list[dict[str, Any]]:
    from argus.intel import leads as L

    store = data.get("leads") or {}
    excerpt = ((store.get("excerpts") or {}).get(cand["id"]) or {}).get("text") or ""
    answers = [str(a.get("text") or "") for a in (store.get("answers") or {}).get(cand["id"]) or []]
    found = L.clues(cand, excerpt, answers, (store.get("pages") or {}).get(cand["id"]))
    seen = {c["id"] for c in found}
    return found + [c for c in (store.get("next") or {}).get(cand["id"]) or [] if c["id"] not in seen]


def _leads_view(data: dict[str, Any]) -> dict[str, Any]:
    from argus.intel import leads as L

    store = data.get("leads") or {}
    results = store.get("results") or {}
    profiles = []
    for cand in _lead_profiles(data):
        excerpt = (store.get("excerpts") or {}).get(cand["id"])
        page = (store.get("pages") or {}).get(cand["id"])
        cl = [{**c, "result": results.get(f"{cand['id']}:{c['id']}")} for c in _clues_of(data, cand)]
        unread = L.social(str(cand["url"])) and not L._texts(cand.get("facts") or {}) and not excerpt and not page
        profiles.append({
            "candidate": cand["id"], "label": cand.get("label"), "url": cand.get("url"), "platform": cand.get("platform") or "",
            "excerpt": excerpt, "clues": cl,
            "page": {k: v for k, v in page.items() if k not in ("text", "segments")} if page else None,
            "limitation": "Argus couldn't read this profile: it asks visitors to sign in. Upload a copy you saved "
                          "while signed in (the page as HTML, or printed to PDF), or paste an excerpt you are "
                          "allowed to use, and Argus takes its clues from that." if unread else "",
            "question": L.QUESTION if all(c["kind"] == "grant" for c in cl) else "",  # a funder alone is a long shot
        })  # fmt: skip
    done = list(results.values())
    supported = [r for r in done if r.get("supported")]
    return {"profiles": profiles, "requests": sum(int(r.get("requests") or 0) for r in done),
            "followed": len(done), "supported": len(supported),
            "independent": sum(1 for r in supported if r.get("independent")), "outcomes": L.OUTCOMES}  # fmt: skip


@router.get("/cases/{case_id}/subjects/{subject_id}/leads")
async def get_leads(case_id: str, subject_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The clues on each profile marked theirs (a DOI, an ORCID iD, their website and what it links to), each with
    the exact text it came from and, once followed, what the original record supports. Nothing is fetched here."""
    await _subject(request, ws, case_id, subject_id)
    return _leads_view(await request.app.state.subjects.data(subject_id) or {})


@router.post("/cases/{case_id}/subjects/{subject_id}/leads/excerpt")
async def lead_excerpt(case_id: str, subject_id: str, body: LeadExcerpt, request: Request,
                       ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Paste what a profile says (one Argus couldn't read, or an answer to its question): its clues are taken from
    it. Only paste what you are allowed to use."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    text = body.text.strip()

    def apply(row: SubjectRow, data: dict[str, Any]) -> bool:
        if body.candidate not in data["candidates"]:
            return False
        excerpts = data.setdefault("leads", {}).setdefault("excerpts", {})
        if text:
            excerpts[body.candidate] = {"text": text, "by": ws.principal.name, "at": _now()}
        else:
            excerpts.pop(body.candidate, None)
        return True

    _, ok = await request.app.state.subjects.change(subject_id, apply)
    if not ok:
        raise HTTPException(status_code=404, detail="Candidate not found")
    await audit(request, ws.principal, "subject.lead_excerpt", subject_id,
                details={"case": case_id, "candidate": body.candidate, "chars": len(text)})  # fmt: skip
    return _leads_view(await request.app.state.subjects.data(subject_id) or {})


@router.post("/cases/{case_id}/subjects/{subject_id}/leads/page", status_code=201)
async def lead_page(case_id: str, subject_id: str, request: Request, candidate: str = Form(..., max_length=64),
                    saved_on: str = Form("", max_length=10), file: UploadFile = File(...),
                    ws: WorkspaceContext = ANALYST):  # fmt: skip
    """A copy of a profile you saved yourself (the page as HTML, or printed to PDF), for a profile Argus can't read.
    The file is kept in the case as evidence (hashed and timestamped, like any upload), and the clues are taken
    from the whole page, each with where on it. Only upload what you are allowed to use."""
    from argus.intel import documents as D
    from argus.intel import leads as L

    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if saved_on and not _date_ok(saved_on):
        raise HTTPException(status_code=422, detail="The date it was saved must be YYYY-MM-DD, and not in the future")
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(candidate)
    if cand is None or cand not in _lead_profiles(data):
        raise HTTPException(status_code=404, detail="Profile not found among those marked theirs")
    limit = min(request.app.state.settings.evidence_max_upload_mb, 20) * 1024 * 1024
    raw = await file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(status_code=413, detail=f"Saved pages up to {limit // (1024 * 1024)} MB can be added")
    name = (file.filename or "").casefold()
    markup = ""
    try:
        if raw.startswith(b"%PDF"):
            doc = await asyncio.to_thread(D.read_pdf, raw, str(cand["url"]))
            media = "application/pdf"
        elif name.endswith((".html", ".htm")) or b"<html" in raw[:4096].lower() or b"<!doctype" in raw[:4096].lower():
            markup = raw.decode("utf-8", errors="replace")
            doc = await asyncio.to_thread(D.read_html, markup, str(cand["url"]))
            media = "text/html"
        else:
            raise HTTPException(status_code=422, detail="Upload the page saved as HTML (.html) or printed to PDF")
    except D.DocumentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    page = L.saved_page(doc, str(cand["url"]), markup)
    note = f"Saved copy of the profile {str(cand.get('label') or cand['url'])[:200]}, uploaded for leads"
    capture = await capture_upload(file.filename or ("profile.pdf" if media == "application/pdf" else "profile.html"),
                                   media, raw, request.app.state.settings, note=note)  # fmt: skip
    saved = await request.app.state.cases.add_capture(case_id, ws.id, capture, by=ws.principal.name, note=note)
    page.update({"capture": saved["id"], "digest": saved["digest"], "filename": capture.manifest["original_filename"],
                 "saved_on": saved_on, "by": ws.principal.name, "at": _now()})  # fmt: skip

    def apply(row: SubjectRow, d: dict[str, Any]) -> bool:
        if candidate not in d["candidates"]:
            return False
        d.setdefault("leads", {}).setdefault("pages", {})[candidate] = page
        return True

    _, ok = await request.app.state.subjects.change(subject_id, apply)
    if not ok:
        raise HTTPException(status_code=404, detail="Candidate not found")
    await audit(request, ws.principal, "subject.lead_page", subject_id,
                details={"case": case_id, "candidate": candidate, "capture": saved["id"], "digest": saved["digest"],
                         "warnings": len(page["warnings"])})  # fmt: skip
    return _leads_view(await request.app.state.subjects.data(subject_id) or {})


@router.delete("/cases/{case_id}/subjects/{subject_id}/leads/page/{candidate}")
async def remove_lead_page(case_id: str, subject_id: str, candidate: str, request: Request,
                           ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Stop taking clues from a saved copy. The file stays in the case's evidence, which is never deleted."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)

    def apply(row: SubjectRow, d: dict[str, Any]) -> bool:
        return ((d.get("leads") or {}).get("pages") or {}).pop(candidate, None) is not None

    _, ok = await request.app.state.subjects.change(subject_id, apply)
    if not ok:
        raise HTTPException(status_code=404, detail="No saved copy for this profile")
    await audit(request, ws.principal, "subject.lead_page_remove", subject_id,
                details={"case": case_id, "candidate": candidate})  # fmt: skip
    return _leads_view(await request.app.state.subjects.data(subject_id) or {})


def _date_ok(value: str) -> bool:
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC) <= datetime.now(UTC)
    except ValueError:
        return False


@router.post("/cases/{case_id}/subjects/{subject_id}/leads/answer")
async def lead_answer(case_id: str, subject_id: str, body: LeadAnswer, request: Request,
                      ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Answer Argus's question: a project, publication or event they were involved in. It becomes a clue."""
    case, _ = await _subject(request, ws, case_id, subject_id)
    _open(case)
    text = " ".join(body.text.split())

    def apply(row: SubjectRow, data: dict[str, Any]) -> bool:
        if body.candidate not in data["candidates"]:
            return False
        answers = data.setdefault("leads", {}).setdefault("answers", {}).setdefault(body.candidate, [])
        if all(a["text"] != text for a in answers):
            answers.append({"text": text, "by": ws.principal.name, "at": _now()})
            del answers[:-10]
        return True

    _, ok = await request.app.state.subjects.change(subject_id, apply)
    if not ok:
        raise HTTPException(status_code=404, detail="Candidate not found")
    await audit(request, ws.principal, "subject.lead_answer", subject_id,
                details={"case": case_id, "candidate": body.candidate})  # fmt: skip
    return _leads_view(await request.app.state.subjects.data(subject_id) or {})


@router.post("/cases/{case_id}/subjects/{subject_id}/leads/follow")
async def follow_lead(case_id: str, subject_id: str, body: LeadFollow, request: Request,
                      ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Look one clue up where it was published (Crossref, ORCID, the site itself), through the case's route, and
    look for the person in it. New clues it gives (an ORCID record's works, the organisations a site links to)
    are listed, not followed."""
    from argus.intel import account_watch
    from argus.intel import leads as L

    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)
    if not await _lead_limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many lookups at once; try again in a minute")
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(body.candidate)
    if cand is None or cand not in _lead_profiles(data):
        raise HTTPException(status_code=404, detail="Profile not found among those marked theirs")
    clue = next((c for c in _clues_of(data, cand) if c["id"] == body.clue), None)
    if clue is None:
        raise HTTPException(status_code=404, detail="Clue not found on this profile")
    route = route_for(request.app.state.settings, case, None)
    names = list((data.get("known") or {}).get("names") or []) or [subject["name"]]
    excerpt = (((data.get("leads") or {}).get("excerpts") or {}).get(cand["id"]) or {}).get("text") or ""
    page = ((data.get("leads") or {}).get("pages") or {}).get(cand["id"])

    async with account_watch.client(request.app.state.settings, route) as http:
        fetch = _lead_fetch(http)

        # what they say about themselves: the profile, and what their own pages said when read
        own = " ".join(str((r.get("passage") or {}).get("quote") or "")
                       for k, r in ((data.get("leads") or {}).get("results") or {}).items()
                       if k.startswith(cand["id"] + ":") and r.get("independent") is False)  # fmt: skip
        search = None
        if clue["kind"] == "work" and available("web_search"):
            keys = {p: own_key(p) for p in SEARCH_ENGINES}

            async def search(query: str) -> list[dict[str, Any]]:
                try:
                    found = await web_search.search(http, query, keys, request.app.state.settings.serpapi_engines)
                except Exception as exc:  # noqa: BLE001 - a failed search is reported as finding nothing
                    logger.info("lead search failed: %s", type(exc).__name__)
                    return []
                return list((found.get("web") or {}).get("results") or [])

        result = await L.follow(fetch, clue, names=names, data=data, profile=L.profile_text(cand, excerpt, page) + " " + own,
                                at=_now(), search=search)  # fmt: skip

    def apply(row: SubjectRow, d: dict[str, Any]) -> None:
        store = d.setdefault("leads", {})
        store.setdefault("results", {})[f"{cand['id']}:{clue['id']}"] = {**result, "candidate": cand["id"]}
        nxt = store.setdefault("next", {}).setdefault(cand["id"], [])
        have = {c["id"] for c in nxt}
        nxt.extend(c for c in result["next"] if c["id"] not in have)
        del nxt[L.MAX_CLUES * 2 :]

    await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.lead", subject_id,
                details={"case": case_id, "candidate": cand["id"], "kind": clue["kind"], "outcome": result["outcome"],
                         "record": result["record"].get("url"), "requests": result["requests"]})  # fmt: skip
    return {"result": result, **_leads_view(await request.app.state.subjects.data(subject_id) or {})}


@router.post("/cases/{case_id}/subjects/{subject_id}/leads/{clue_id}/keep", status_code=201)
async def keep_lead(case_id: str, subject_id: str, clue_id: str, body: LeadKeep, request: Request,
                    ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Keep what a lead supports: a case note with the whole chain and the exact passage, and, for a profile that
    was found rather than given, evidence that it is theirs."""
    from argus.intel import hypotheses as H
    from argus.intel import leads as L

    case, subject = await _subject(request, ws, case_id, subject_id)
    _open(case)
    data = await request.app.state.subjects.data(subject_id) or {}
    cand = (data.get("candidates") or {}).get(body.candidate)
    result = ((data.get("leads") or {}).get("results") or {}).get(f"{body.candidate}:{clue_id}")
    clue = next((c for c in _clues_of(data, cand) if c["id"] == clue_id), None) if cand else None
    if cand is None or result is None or clue is None:
        raise HTTPException(status_code=404, detail="Lead not found: follow it first")
    if not result.get("supported") and result.get("outcome") != "org_only":
        raise HTTPException(status_code=409, detail="This lead doesn't support anything to keep")
    if result.get("kept"):
        raise HTTPException(status_code=409, detail="Already kept")
    title, text = L.as_note(subject["name"], str(cand.get("label")), clue, result,
                            ((data.get("leads") or {}).get("pages") or {}).get(cand["id"]))  # fmt: skip
    item = await request.app.state.cases.add_item(
        case_id, by=ws.principal.name, kind="note", title=title, body=text[:5000],
        data={"lead": {"subject": subject_id, "candidate": cand["id"], "clue": clue, "record": result["record"],
                       "independent": result["independent"], "passage": result.get("passage")}},
    )  # fmt: skip
    evidence_id = None
    if not cand.get("confirmed_from_known") and result.get("supported"):  # the organisation alone says nothing of them
        ev = H.new_evidence(L.evidence_text(clue, result, str(cand.get("label"))), "same", L.strength(result),
                            str(result["record"].get("url") or ""), by=ws.principal.name, at=_now(),
                            eid=f"hx_{secrets.token_hex(6)}", reliability=result["reliability"],
                            independent=bool(result["independent"]))  # fmt: skip
        evidence_id = ev["id"]

    def apply(row: SubjectRow, d: dict[str, Any]) -> None:
        r = d.setdefault("leads", {}).setdefault("results", {}).get(f"{body.candidate}:{clue_id}")
        if r is not None:
            r["kept"] = {"item_id": item["id"], "evidence": evidence_id, "by": ws.principal.name, "at": _now()}
        if evidence_id:
            h = d["candidates"][body.candidate].setdefault("hypotheses", {})
            items = h.setdefault("evidence", [])
            if len(items) < H.MAX_EVIDENCE:
                items.append(ev)

    await request.app.state.subjects.change(subject_id, apply)
    await audit(request, ws.principal, "subject.lead_keep", subject_id,
                details={"case": case_id, "candidate": cand["id"], "item": item["id"], "evidence": evidence_id,
                         "independent": result["independent"]})  # fmt: skip
    return {"item_id": item["id"], "evidence": evidence_id}
