"""Reading many documents at once (1.232.0): names and dates found in each document of a case, or each translated,
sent to Anthropic together as one Message Batch at half price and answered within 24 hours.

Like every AI request a batch needs AI on in the workspace, counts against its budget and can need a second
administrator's approval. Credits are taken when it is sent; those for documents that fail are given back. Each
answer is checked against its own document exactly as for a single request, and nothing is added to the case until
an investigator adds it.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from argus.accounts import ai_billing, connect_client
from argus.api.analyst_routes import ANALYST, Language, _status, case_documents
from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, ai_gate, audit
from argus.core.settings import get_settings
from argus.intel import batches
from argus.intel.analyst import AnalystError
from argus.intel.relationships import redact_protected
from argus.security.ratelimit import SlidingWindowLimiter

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["analyst"])
_limiter = SlidingWindowLimiter(limit=6, window=60, name="analyst-batch")
Kind = Literal["extract", "translate"]
RECHECK = timedelta(seconds=20)  # how often opening a batch asks Anthropic where it is
POLL_SECONDS = 60
GIVE_UP = timedelta(days=29)  # Anthropic keeps a batch's answers 29 days: after that they can't be collected


class BatchRequest(BaseModel):
    kind: Kind = Field(description="extract: names and dates found in each document; translate: each translated")
    to: Language = "English"
    documents: list[str] | None = Field(
        default=None, max_length=batches.MAX_DOCUMENTS, description="Evidence to read (capture ids); default: all"
    )
    acknowledged: bool = Field(default=False, description="Confirms the documents may be sent to Anthropic")


async def _readable(app: Any, case_id: str, selected: list[str] | None,
                    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:  # fmt: skip
    """The case's items, its documents with text (protected people blanked), and the titles of those without."""
    found = await case_documents(app, case_id, selected)
    items, found = redact_protected(await app.state.cases.items(case_id), found)
    readable = [d for d in found if (d["text"] or "").strip()]
    return items, readable, [d["title"] for d in found if not (d["text"] or "").strip()]


@router.get("/cases/{case_id}/batches/preview")
async def batch_preview(case_id: str, request: Request, kind: Kind = "extract",
                        ws: WorkspaceContext = ANALYST):  # fmt: skip
    """What reading every document of the case as a batch would send, and what it costs (half the usual price)."""
    case = await _case(request, ws, case_id)
    _items, readable, unreadable = await _readable(request.app, case_id, None)
    status = await _status(request, ws.id)
    docs = []
    for d in readable:
        text, _checker = batches.document_material(kind, case, d)
        docs.append({"id": d["id"], "title": d["title"], "characters": len(text),
                     "shortened": batches.shortened(kind, d), "price": batches.price(kind, len(text))})  # fmt: skip
    price = sum(d["price"] for d in docs)
    left = await ai_billing.quote(request.app, ws.id, kind, 0)
    return {**status, "kind": kind, "documents": docs, "unreadable": unreadable,
            "too_many": len(docs) > batches.MAX_DOCUMENTS, "max_documents": batches.MAX_DOCUMENTS,
            "characters": sum(d["characters"] for d in docs), "price": price if status["charged"] else 0,
            "credits_available": left["available"] if left else None,
            "anonymous_case": case["opsec_mode"] == "anonymous"}  # fmt: skip


@router.post("/cases/{case_id}/batches", status_code=201)
async def start_batch(case_id: str, body: BatchRequest, request: Request, ws: WorkspaceContext = ANALYST):
    """Send the case's documents as one batch: one request per document, answered within 24 hours."""
    if not body.acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that these documents may be sent to Anthropic (the "
                                                    "company that makes Claude)")  # fmt: skip
    if connect_client.ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst needs a Claude API key: the owner adds it in the "
                                                    "owner console (AI analyst) or sets ARGUS_ANTHROPIC_API_KEY")  # fmt: skip
    if not await _limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many analyst requests; wait a minute")
    case = await _case(request, ws, case_id)
    _items, readable, _unreadable = await _readable(request.app, case_id, body.documents)
    if not readable:
        raise HTTPException(status_code=422, detail="None of these documents has text to read (photos, empty files)")
    if len(readable) > batches.MAX_DOCUMENTS:
        raise HTTPException(status_code=422, detail=f"Choose at most {batches.MAX_DOCUMENTS} documents for one batch")
    what = "translate them into " + body.to if body.kind == "translate" else "find names and dates in them"
    await ai_gate(request, ws, f"{case_id}:batch:{body.kind}",
                  f"Send {len(readable)} documents of {case['title'][:60]} to the AI analyst to {what}")  # fmt: skip
    texts = [batches.document_material(body.kind, case, d)[0] for d in readable]
    credits = sum(batches.price(body.kind, len(t)) for t in texts)
    app = request.app
    account = await ai_billing.billed_account(app, ws.id)
    charge = None
    if account is not None:
        charge = await app.state.credits.charge(
            account, credits, f"ai/batch {body.kind}", used_by=ws.principal.name[:32]
        )
        if charge is None:
            raise HTTPException(status_code=402, detail=ai_billing.OUT_OF_CREDITS)
    details = {"task": body.kind, "batch": True, "documents": len(readable), "characters": sum(map(len, texts)),
               "via": connect_client.ai_access(), "anonymous_case": case["opsec_mode"] == "anonymous",
               **({"to": body.to} if body.kind == "translate" else {})}  # fmt: skip
    try:
        sent = await batches.submit(body.kind, texts, key=connect_client.anthropic_key(), settings=get_settings(),
                                    to=body.to)  # fmt: skip
    except AnalystError as exc:
        if charge is not None and account is not None:
            await app.state.credits.refund(account, charge, f"ai/batch {body.kind} failed")
        await audit(request, ws.principal, "case.analyst", case_id, details={**details, "error": exc.detail[:200]})
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    action = "sent for AI translation" if body.kind == "translate" else "sent for AI analysis"
    for d in readable:  # the evidence left Argus: its chain of custody says where it went
        await app.state.cases.log(d["id"], by=ws.principal.name, action=action,
                                  detail=f"{body.kind} (batch), to Anthropic (Claude)")  # fmt: skip
    documents = [{"capture": d["id"], "title": d["title"][:300], "characters": len(t),
                  "shortened": batches.shortened(body.kind, d)} for d, t in zip(readable, texts, strict=True)]  # fmt: skip
    row = await app.state.ai_batches.create(
        workspace_id=ws.id, case_id=case_id, kind=body.kind, to=body.to if body.kind == "translate" else "",
        batch_ref=sent["id"], model=sent["model"], documents=documents, by=ws.principal.name,
        charge={"account": account, **charge} if charge is not None else None)  # fmt: skip
    await audit(request, ws.principal, "case.analyst", case_id,
                details={**details, "batch": row["id"], "model": sent["model"], "credits": credits if charge else 0})  # fmt: skip
    return row


@router.get("/cases/{case_id}/batches")
async def list_batches(case_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    await _case(request, ws, case_id)
    return await request.app.state.ai_batches.for_case(case_id)


@router.get("/cases/{case_id}/batches/{batch_id}")
async def get_batch(case_id: str, batch_id: str, request: Request, refresh: bool = Query(default=True),
                    ws: WorkspaceContext = ANALYST):  # fmt: skip
    """A batch, asking Anthropic where it is if it hasn't been asked for a while; with its checked answers once
    it has ended (``merged``: the names and dates of every document as one list to review)."""
    await _case(request, ws, case_id)
    row = await request.app.state.ai_batches.get(batch_id, case_id)
    if row is None:
        raise HTTPException(status_code=404, detail="No such batch in this case")
    if refresh and row["status"] == "submitted" and _due(row) and connect_client.ai_access() is not None:
        try:
            await refresh_batch(request.app, row)
        except AnalystError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
        row = await request.app.state.ai_batches.get(batch_id, case_id) or row
    if row["kind"] == "extract" and row["results"]:
        row["merged"] = batches.merged(row["results"], await request.app.state.cases.items(case_id))
    return row


@router.post("/cases/{case_id}/batches/{batch_id}/cancel")
async def cancel_batch(case_id: str, batch_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    """Stop a batch: documents not yet answered are given up, and their credits given back."""
    await _case(request, ws, case_id)
    row = await request.app.state.ai_batches.get(batch_id, case_id)
    if row is None:
        raise HTTPException(status_code=404, detail="No such batch in this case")
    if row["status"] != "submitted":
        raise HTTPException(status_code=409, detail="This batch has already ended")
    try:
        await batches.cancel(row["batch_ref"], key=connect_client.anthropic_key())
    except AnalystError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    await audit(request, ws.principal, "case.analyst", case_id, details={"task": row["kind"], "batch": batch_id,
                                                                         "cancelled": True})  # fmt: skip
    return {**row, "cancelling": True}


# ---------------------------------------------------------------------------- collecting the answers
def _due(row: dict[str, Any]) -> bool:
    checked = row.get("checked_at")
    return checked is None or datetime.fromisoformat(checked) < datetime.now(UTC) - RECHECK


async def refresh_batch(app: Any, row: dict[str, Any]) -> None:
    """Ask Anthropic where a batch is; once it has ended, collect and check its answers."""
    if datetime.fromisoformat(row["created_at"]) < datetime.now(UTC) - GIVE_UP:
        await _give_up(app, row)
        return
    key = connect_client.anthropic_key()
    found = await batches.state(row["batch_ref"], key=key)
    if found["status"] != "ended":
        await app.state.ai_batches.checked(row["id"], found["counts"])
        return
    if not await app.state.ai_batches.claim(row["id"]):
        return  # another process is collecting it
    try:
        await _collect(app, row, found["counts"], key)
    except Exception as exc:
        await app.state.ai_batches.release(row["id"], str(getattr(exc, "detail", "") or exc)[:300])
        raise


async def _collect(app: Any, row: dict[str, Any], counts: dict[str, Any], key: str) -> None:
    kind = row["kind"]
    case = await app.state.cases.info(row["case_id"])
    answers = await batches.answers(kind, row["batch_ref"], row["model"], key=key)
    by_id: dict[str, dict[str, Any]] = {}
    if case is not None:
        _items, readable, _ = await _readable(app, row["case_id"], [d["capture"] for d in row["documents"]])
        by_id = {d["id"]: d for d in readable}
    results, failed, tokens_in, tokens_out, cost, model = [], 0, 0, 0, 0.0, row["model"]
    priced = True
    for i, meta in enumerate(row["documents"]):
        answer = answers.get(batches.custom_id(i)) or {"ok": False, "error": "No answer came back"}
        doc = by_id.get(meta["capture"])
        if answer["ok"] and doc is not None and case is not None:
            usage = answer.get("usage") or {}
            tokens_in += int(usage.get("input_tokens") or 0)
            tokens_out += int(usage.get("output_tokens") or 0)
            if usage.get("cost_usd") is None:
                priced = False
            else:
                cost += float(usage["cost_usd"])
            model = answer.get("model") or model
            _text, checker = batches.document_material(kind, case, doc)
            results.append({"capture": meta["capture"], "title": meta["title"], "ok": True,
                            "result": batches.check(kind, answer, checker, i, doc)})  # fmt: skip
        else:
            error = answer.get("error") if not answer["ok"] else "The document is no longer in the case"
            results.append({"capture": meta["capture"], "title": meta["title"], "ok": False, "error": error})
            failed += batches.price(kind, int(meta.get("characters") or 0))
    charge = await app.state.ai_batches.charge_of(row["id"])
    charged = int((charge or {}).get("charged") or 0)
    refunded = min(failed, charged)
    if charge and refunded:
        part = {"charged": refunded, "from_allowance": min(refunded, int(charge.get("from_allowance") or 0)),
                "used_by": charge.get("used_by", "")}  # fmt: skip
        await app.state.credits.refund(charge["account"], part, f"ai/batch {kind}: documents not answered")
    try:
        await app.state.ai_usage.record(workspace_id=row["workspace_id"], task=kind, model=str(model or ""),
                                        via="own_key", input_tokens=tokens_in, output_tokens=tokens_out,
                                        cost_usd=round(cost, 6) if priced else None, credits=charged - refunded)  # fmt: skip
    except Exception:  # recording must never lose the answers the workspace paid for
        logger.exception("Could not record AI usage for batch %s", row["id"])
    cancelled = not any(r["ok"] for r in results) and all(r.get("error") == "Cancelled" for r in results)
    await app.state.ai_batches.finish(row["id"], status="cancelled" if cancelled else "ended", results=results,
                                      counts={**counts, "refunded_credits": refunded})  # fmt: skip


async def _give_up(app: Any, row: dict[str, Any]) -> None:
    """A batch whose answers could not be collected while Anthropic kept them: failed, and its credits given back."""
    if not await app.state.ai_batches.claim(row["id"]):
        return
    charge = await app.state.ai_batches.charge_of(row["id"])
    if charge and int(charge.get("charged") or 0):
        await app.state.credits.refund(charge["account"], charge, f"ai/batch {row['kind']}: answers never collected")
    await app.state.ai_batches.finish(row["id"], status="failed", results=None, counts=row.get("counts") or {},
                                      error="The answers could not be collected while Anthropic kept them (29 days)")  # fmt: skip


async def poll_forever(app: Any) -> None:
    """The scheduler's loop: check waiting batches every minute and collect those that have ended."""
    while True:
        await asyncio.sleep(POLL_SECONDS)
        if connect_client.ai_access() is None:
            continue
        try:
            for row in await app.state.ai_batches.pending():
                if not _due(row):
                    continue
                try:
                    await refresh_batch(app, row)
                except AnalystError as exc:
                    logger.warning("AI batch %s: %s", row["id"], exc.detail)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Checking AI batches failed")
