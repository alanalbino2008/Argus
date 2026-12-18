"""Reading many documents at once as a Message Batch (1.232.0): half price, answered later, each answer checked."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from argus.accounts import connect_client
from argus.intel import analyst, batches
from tests.test_accounts_signin import clock  # noqa: F401 - the authenticator's clock
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_ai_policy import ai_client  # noqa: F401 (fixture)
from tests.test_analyst import analyst_client, claude  # noqa: F401 (fixtures)
from tests.test_cases import new_case
from tests.test_hosted_plans import CASE, charging, server, sign_up, stripe_fake  # noqa: F401

MINUTES = "Jane Doe is treasurer of Hope Relief Ltd. The board met on 4 March 2024."
LETTER = "Tom Roe wrote to Hope Relief Ltd on 9 May 2024 asking for his donation back."


def _extraction(text):
    if "Jane Doe" in text:
        return {"entities": [
            {"type": "person", "value": "Jane Doe", "details": "treasurer", "quote": "Jane Doe is treasurer",
             "source": "D1", "possible_minor": False},
            {"type": "organisation", "value": "Hope Relief Ltd", "details": "", "quote": "Hope Relief Ltd",
             "source": "D1", "possible_minor": False}],
            "events": [{"title": "Board meeting", "date": "2024-03-04", "quote": "The board met on 4 March 2024",
                        "source": "D1"}]}  # fmt: skip
    return {"entities": [
        {"type": "person", "value": "Tom Roe", "details": "", "quote": "Tom Roe wrote", "source": "D1",
         "possible_minor": False},
        {"type": "organisation", "value": "Hope Relief Ltd", "details": "", "quote": "to Hope Relief Ltd",
         "source": "D1", "possible_minor": False},  # also in the minutes: shown once
        {"type": "person", "value": "Made Up", "details": "", "quote": "never said", "source": "D1",
         "possible_minor": False}],
        "events": []}  # fmt: skip


class FakeBatches:
    """Anthropic's Message Batches: keeps the requests, ends when told, answers with ``reply(params)``."""

    def __init__(self, reply):
        self.reply, self.created, self.status, self.cancelled = reply, [], "in_progress", []

    async def create(self, *, requests):
        self.created.append(list(requests))
        return SimpleNamespace(id=f"msgbatch_{len(self.created)}", processing_status="in_progress")

    async def retrieve(self, batch_id):
        n = len(self.created[-1])
        done = self.status == "ended"
        return SimpleNamespace(
            processing_status=self.status,
            request_counts=SimpleNamespace(
                processing=0 if done else n, succeeded=n if done else 0, errored=0, canceled=0, expired=0
            ),
        )

    async def cancel(self, batch_id):
        self.cancelled.append(batch_id)
        self.status = "ended"

    async def results(self, batch_id):
        requests = self.created[int(batch_id.split("_")[1]) - 1]

        async def items():
            for r in requests:
                if self.cancelled:
                    yield SimpleNamespace(custom_id=r["custom_id"], result=SimpleNamespace(type="canceled"))
                    continue
                text = self.reply(r["params"])
                if text is None:
                    error = SimpleNamespace(error=SimpleNamespace(message="overloaded"))
                    yield SimpleNamespace(custom_id=r["custom_id"], result=SimpleNamespace(type="errored", error=error))
                    continue
                message = SimpleNamespace(stop_reason="end_turn", model="claude-opus-5-5",
                                          content=[SimpleNamespace(type="text", text=text)],
                                          usage=SimpleNamespace(input_tokens=1_000_000, output_tokens=0,
                                                                cache_read_input_tokens=0,
                                                                cache_creation_input_tokens=0))  # fmt: skip
                yield SimpleNamespace(
                    custom_id=r["custom_id"], result=SimpleNamespace(type="succeeded", message=message)
                )

        return items()


def _material(params):
    return params["messages"][0]["content"][0]["text"]


@pytest.fixture
def anthropic_batches(claude):  # noqa: F811
    fake = FakeBatches(lambda params: json.dumps(_extraction(_material(params))))
    claude.messages.batches = fake
    return fake


def _case_with_documents(c):
    case = new_case(c).json()
    docs = [c.post(f"/api/cases/{case['id']}/uploads", files={"file": (name, text.encode(), "text/plain")}).json()
            for name, text in (("minutes.txt", MINUTES), ("letter.txt", LETTER))]  # fmt: skip
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
    c.post(f"/api/cases/{case['id']}/uploads", files={"file": ("photo.png", png, "image/png")})
    return case, docs


# ---------------------------------------------------------------------------- the parts
def test_a_batch_costs_half_and_repeats_are_shown_once():
    assert batches.price("extract", 1000) == -(-analyst.price("extract", 1000) // 2)
    assert batches.price("translate", 1000) == 5
    rows = [{"result": {"entities": [{"type": "person", "value": "Jane Doe"}], "events": [],
                        "possible_minors_removed": 1}},
            {"result": {"entities": [{"type": "person", "value": "jane  doe"}, {"type": "person", "value": "Tom"}],
                        "events": [{"title": "Met", "occurred_at": "2024-03-04T00:00:00+00:00"}]}},
            {"ok": False, "error": "Cancelled"}]  # fmt: skip
    items = [{"kind": "entity", "title": "Tom", "data": {"type": "person", "value": "Tom"}}]
    m = batches.merged(rows, items)
    assert [e["value"] for e in m["entities"]] == ["Jane Doe", "Tom"] and m["entities"][1]["already_in_case"]
    assert len(m["events"]) == 1 and m["possible_minors_removed"] == 1


# ---------------------------------------------------------------------------- the API
def test_every_document_is_read_in_one_batch_and_each_answer_checked_against_it(analyst_client, claude,  # noqa: F811
                                                                                anthropic_batches):  # fmt: skip
    c = analyst_client
    case, docs = _case_with_documents(c)
    base = f"/api/cases/{case['id']}/batches"

    preview = c.get(f"{base}/preview?kind=extract").json()
    assert [d["title"] for d in preview["documents"]] == ["minutes.txt", "letter.txt"]
    assert preview["unreadable"] == ["photo.png"] and preview["price"] == 0 and not preview["too_many"]
    assert c.post(base, json={"kind": "extract"}).status_code == 428
    assert not anthropic_batches.created

    started = c.post(base, json={"kind": "extract", "acknowledged": True})
    assert started.status_code == 201, started.text
    row = started.json()
    assert row["status"] == "submitted" and row["kind"] == "extract" and len(row["documents"]) == 2
    sent = anthropic_batches.created[0]
    assert [r["custom_id"] for r in sent] == ["doc-0", "doc-1"]
    assert "Jane Doe is treasurer" in _material(sent[0]["params"]) and "Tom Roe" not in _material(sent[0]["params"])
    params = sent[0]["params"]
    assert params["model"] == "claude-chosen-test" and "fallbacks" not in params and "stream" not in params
    assert "cache_control" not in params["messages"][0]["content"][0]  # nothing shared between documents
    assert params["output_config"]["format"]["schema"] == analyst.SCHEMAS["extract"]
    custody = [e["detail"] for e in c.get(f"/api/evidence/{docs[0]['id']}").json()["custody"]]
    assert "extract (batch), to Anthropic (Claude)" in custody

    waiting = c.get(f"{base}/{row['id']}").json()
    assert waiting["status"] == "submitted" and waiting["counts"]["processing"] == 2 and waiting["results"] is None
    assert [b["id"] for b in c.get(base).json()] == [row["id"]]

    anthropic_batches.status = "ended"
    from argus.api import batch_routes  # the batch was checked a moment ago: ask again without waiting

    batch_routes.RECHECK = batch_routes.timedelta(0)
    try:
        done = c.get(f"{base}/{row['id']}").json()
    finally:
        batch_routes.RECHECK = batch_routes.timedelta(seconds=20)
    assert done["status"] == "ended" and all(r["ok"] for r in done["results"])
    merged = done["merged"]
    by_value = {e["value"]: e for e in merged["entities"]}
    assert set(by_value) == {"Jane Doe", "Hope Relief Ltd", "Tom Roe", "Made Up"}
    assert by_value["Jane Doe"]["source"]["ref"] == "D1" and by_value["Tom Roe"]["source"]["ref"] == "D2"
    assert by_value["Tom Roe"]["source"]["title"] == "letter.txt" and by_value["Tom Roe"]["verified"]
    assert by_value["Made Up"]["verified"] is False  # its quote isn't in the letter
    assert merged["events"][0]["occurred_at"].startswith("2024-03-04")
    usage = c.get("/api/ai/policy").json()
    assert usage["requests"] == 1  # the batch is recorded once, with its tokens


def test_a_translation_batch_flags_each_document_and_failures(analyst_client, claude):  # noqa: F811
    c = analyst_client

    def reply(params):
        text = _material(params)
        if "Tom Roe" in text:
            return None  # this request fails
        return json.dumps({"language": "English", "paragraphs": [{"n": 1, "text": "Jane is treasurer. Met on 14 March 2024."}],
                           "notes": []})  # fmt: skip

    fake = FakeBatches(reply)
    claude.messages.batches = fake
    case, _docs = _case_with_documents(c)
    base = f"/api/cases/{case['id']}/batches"
    row = c.post(base, json={"kind": "translate", "to": "German", "acknowledged": True}).json()
    sent = fake.created[0][0]["params"]["messages"][0]["content"]
    assert sent[1]["text"] == "TARGET LANGUAGE: German" and sent[-1]["text"] == analyst.TASK_PROMPTS["translate"]
    fake.status = "ended"
    from argus.api import batch_routes

    batch_routes.RECHECK = batch_routes.timedelta(0)
    try:
        done = c.get(f"{base}/{row['id']}").json()
    finally:
        batch_routes.RECHECK = batch_routes.timedelta(seconds=20)
    first, second = done["results"]
    assert first["ok"] and first["result"]["numbers_differ"] == [1] and done["to"] == "German"
    assert second["ok"] is False and second["error"] == "overloaded"
    assert "merged" not in done


def test_a_batch_can_be_cancelled(analyst_client, claude, anthropic_batches):  # noqa: F811
    c = analyst_client
    case, _docs = _case_with_documents(c)
    base = f"/api/cases/{case['id']}/batches"
    row = c.post(base, json={"kind": "extract", "acknowledged": True}).json()
    assert c.post(f"{base}/{row['id']}/cancel").json()["cancelling"]
    from argus.api import batch_routes

    batch_routes.RECHECK = batch_routes.timedelta(0)
    try:
        done = c.get(f"{base}/{row['id']}").json()
    finally:
        batch_routes.RECHECK = batch_routes.timedelta(seconds=20)
    assert done["status"] == "cancelled" and done["results"][0]["error"] == "Cancelled"
    assert c.post(f"{base}/{row['id']}/cancel").status_code == 409


def test_no_batch_where_ai_is_off(ai_client, claude, anthropic_batches):  # noqa: F811
    c = ai_client
    case, _docs = _case_with_documents(c)
    r = c.post(f"/api/cases/{case['id']}/batches", json={"kind": "extract", "acknowledged": True})
    assert r.status_code == 403 and not anthropic_batches.created


def test_a_batch_takes_half_the_credits_and_gives_back_those_of_failed_documents(server, clock, monkeypatch):  # noqa: F811
    charging(server)
    fake = FakeBatches(
        lambda params: None if "Tom Roe" in _material(params) else json.dumps(_extraction(_material(params)))
    )
    client = SimpleNamespace(messages=SimpleNamespace(batches=fake))
    monkeypatch.setattr(analyst, "_client", lambda key: client)
    monkeypatch.setattr(connect_client, "ai_access", lambda: "own_key")
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    case = b.post("/api/cases", json=CASE).json()
    for name, text in (("minutes.txt", MINUTES), ("letter.txt", LETTER)):
        b.post(f"/api/cases/{case['id']}/uploads", files={"file": (name, text.encode(), "text/plain")})
    preview = b.get(f"/api/cases/{case['id']}/batches/preview?kind=extract").json()
    assert preview["price"] == 2 * batches.price("extract", preview["documents"][0]["characters"]) == 10

    row = b.post(f"/api/cases/{case['id']}/batches", json={"kind": "extract", "acknowledged": True})
    assert row.status_code == 201, row.text
    assert row.json()["credits"] == 10 and b.get("/api/plan").json()["credits"]["available"] == 40
    fake.status = "ended"
    from argus.api import batch_routes

    found = server.portal.call(server.app.state.ai_batches.get, row.json()["id"])
    server.portal.call(batch_routes.refresh_batch, server.app, found)
    assert b.get("/api/plan").json()["credits"]["available"] == 45  # the letter's 5 credits came back
    month = server.portal.call(server.app.state.ai_usage.month)
    assert month["requests"] == 1 and month["credits"] == 5
    assert month["by_task"]["extract"]["cost_usd"] == pytest.approx(2.0)  # 1M input tokens at half of US$4


def test_a_batch_never_collected_is_given_up_after_29_days(analyst_client, claude, anthropic_batches):  # noqa: F811
    from datetime import UTC, datetime, timedelta

    from argus.api import batch_routes

    c = analyst_client
    case, _docs = _case_with_documents(c)
    row = c.post(f"/api/cases/{case['id']}/batches", json={"kind": "extract", "acknowledged": True}).json()
    old = {**row, "created_at": (datetime.now(UTC) - timedelta(days=30)).isoformat()}
    c.portal.call(batch_routes.refresh_batch, c.app, old)
    done = c.get(f"/api/cases/{case['id']}/batches/{row['id']}").json()
    assert done["status"] == "failed" and "29 days" in done["error"] and done["results"] is None
