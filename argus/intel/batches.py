"""Reading many documents at once (1.232.0): one AI request per document, sent together as a Message Batch.

A batch costs half the price of the same requests sent one by one, and Anthropic answers within 24 hours (most
within an hour), so it suits a case with many documents: names and dates found in each, or each translated. Each
document is its own request, so its answer is checked against that document alone, exactly as for a single one.

This module builds the requests, sends the batch, reads its state and its answers. Storing, charging and checking the
answers are done by ``argus.api.batch_routes``.
"""

from __future__ import annotations

from typing import Any

from argus.core.settings import Settings
from argus.intel import analyst, translation
from argus.intel.analyst import AnalystError, Material, build_material

KINDS = ("extract", "translate")
MAX_DOCUMENTS = 200  # in one batch
MAX_DOCUMENT_CHARS = 100_000  # read from each document for names and dates (a translation reads up to 60,000)
DISCOUNT = 0.5  # a batch costs half the price of the same requests one by one


def custom_id(index: int) -> str:
    return f"doc-{index}"


def document_material(kind: str, case: dict[str, Any], doc: dict[str, Any]) -> tuple[str, Any]:
    """What is sent for one document: ``(text, checker)``, where ``checker`` is the Material (names and dates) or the
    numbered paragraphs (a translation) its answer is checked against."""
    if kind == "translate":
        paras, _shortened = translation.paragraphs(doc["text"] or "")
        return translation.material(doc["title"], paras), paras
    material = build_material({"title": case.get("title"), "purpose": case.get("purpose")}, [], [doc],
                              max_chars=MAX_DOCUMENT_CHARS + 2_000)  # fmt: skip
    return material.text, material


def shortened(kind: str, doc: dict[str, Any]) -> bool:
    size = len(doc["text"] or "")
    return size > (translation.MAX_CHARS if kind == "translate" else MAX_DOCUMENT_CHARS)


def price(kind: str, chars: int) -> int:
    """Credits for one document in a batch: half the price of the same request sent alone, rounded up."""
    return -(-analyst.price(kind, chars) // 2)


async def submit(kind: str, texts: list[str], *, key: str, settings: Settings, to: str = "") -> dict[str, Any]:
    """Send one request per text as a batch: ``{"id", "model", "status"}``. No prompt cache: every document is
    different, so there is no shared part to reuse."""
    import anthropic

    extra = translation.instruction(to) if kind == "translate" else ""
    client = analyst._client(key)
    try:
        model = await analyst._model(client, settings, key, kind)
        requests = []
        for i, text in enumerate(texts):
            params = analyst.build_request(kind, text, settings=settings, extra=extra, cache=False)
            requests.append({"custom_id": custom_id(i), "params": {**params, "model": model}})
        batch = await client.messages.batches.create(requests=requests)
    except anthropic.AnthropicError as exc:
        mapped = analyst.api_error(exc)
        if mapped is None:
            raise
        raise mapped from exc
    return {"id": batch.id, "model": model, "status": batch.processing_status}


async def state(batch_id: str, *, key: str) -> dict[str, Any]:
    """Where a batch is: ``{"status": "in_progress" | "canceling" | "ended", "counts": {...}}``."""
    import anthropic

    client = analyst._client(key)
    try:
        batch = await client.messages.batches.retrieve(batch_id)
    except anthropic.AnthropicError as exc:
        mapped = analyst.api_error(exc)
        if mapped is None:
            raise
        raise mapped from exc
    counts = batch.request_counts
    return {"status": batch.processing_status,
            "counts": {k: int(getattr(counts, k, 0) or 0)
                       for k in ("processing", "succeeded", "errored", "canceled", "expired")}}  # fmt: skip


async def cancel(batch_id: str, *, key: str) -> None:
    import anthropic

    client = analyst._client(key)
    try:
        await client.messages.batches.cancel(batch_id)
    except anthropic.AnthropicError as exc:
        mapped = analyst.api_error(exc)
        if mapped is None:
            raise
        raise mapped from exc


async def answers(kind: str, batch_id: str, model: str, *, key: str) -> dict[str, dict[str, Any]]:
    """Each request's answer, by custom id: ``{"ok": True, "output", "model", "usage"}`` or ``{"ok": False,
    "error"}`` (an answer that failed, was cancelled, expired or couldn't be read)."""
    import anthropic

    client = analyst._client(key)
    out: dict[str, dict[str, Any]] = {}
    try:
        async for item in await client.messages.batches.results(batch_id):
            result = item.result
            if result.type == "succeeded":
                try:
                    answer = analyst.read_answer(kind, result.message, model, discount=DISCOUNT)
                except AnalystError as exc:
                    out[item.custom_id] = {"ok": False, "error": exc.detail}
                    continue
                out[item.custom_id] = {"ok": True, **answer}
            elif result.type == "errored":
                error = getattr(getattr(result, "error", None), "error", None)
                out[item.custom_id] = {
                    "ok": False,
                    "error": str(getattr(error, "message", "") or "The request failed")[:300],
                }
            else:
                out[item.custom_id] = {"ok": False, "error": {"canceled": "Cancelled", "expired": "Not answered within "
                                       "24 hours"}.get(result.type, result.type)}  # fmt: skip
    except anthropic.AnthropicError as exc:
        mapped = analyst.api_error(exc)
        if mapped is None:
            raise
        raise mapped from exc
    return out


def check(kind: str, answer: dict[str, Any], checker: Any, index: int, doc: dict[str, Any]) -> dict[str, Any]:
    """One document's answer checked against that document, as for a single request. Names and dates cite the
    document by its place in the batch (D1, D2...)."""
    if kind == "translate":
        return translation.check(answer["output"], checker)
    if not isinstance(checker, Material):
        raise TypeError("names and dates are checked against the document's material")
    found = analyst.check("extract", answer["output"], checker, [])
    ref = f"D{index + 1}"
    for row in (*found["entities"], *found["events"]):
        if row.get("source"):
            row["source"] = {**row["source"], "ref": ref, "title": doc["title"]}
    return found


def merged(rows: list[dict[str, Any]], items: list[dict[str, Any]]) -> dict[str, Any]:
    """The names and dates found in every document, as one extraction to review: repeats across documents shown
    once (the first), and those already in the case marked."""
    known = {(str((i.get("data") or {}).get("type")), analyst._norm(str((i.get("data") or {}).get("value") or i["title"])))
             for i in items if i["kind"] == "entity"}  # fmt: skip
    known_events = {
        ((i.get("occurred_at") or "")[:10], analyst._norm(i["title"])) for i in items if i["kind"] == "event"
    }
    entities, events, seen, seen_events, minors = [], [], set(), set(), 0
    for row in rows:
        result = row.get("result") or {}
        minors += int(result.get("possible_minors_removed") or 0)
        for e in result.get("entities", []):
            key = (e["type"], analyst._norm(e["value"]))
            if key not in seen:
                seen.add(key)
                entities.append({**e, "already_in_case": key in known})
        for ev in result.get("events", []):
            key = ((ev.get("occurred_at") or "")[:10], analyst._norm(ev["title"]))
            if key not in seen_events:
                seen_events.add(key)
                events.append({**ev, "already_in_case": key in known_events})
    return {"entities": entities, "events": events, "possible_minors_removed": minors}
