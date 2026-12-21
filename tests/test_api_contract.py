"""1.249.0: the API contract (a checked snapshot), Idempotency-Key, ETags and If-Match, successor and deprecation
headers."""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from argus.api import contract
from argus.api.http_contract import KEEP, STALE, HttpContractMiddleware, etag_of
from argus.storage.db import IdempotencyKeyRow
from tests.conftest import ADMIN_KEY

PURPOSE = "Fraud report R-40"


def _case_body(**extra):
    return {"title": "Fraud ring", "purpose": PURPOSE, "confirmed": True, **extra}


def _cases(c):
    return c.get("/api/cases").json()


def _count(c):
    data = _cases(c)
    return len(data["cases"] if isinstance(data, dict) else data)


# ---------------------------------------------------------------------------- the contract
def test_the_api_matches_its_contract():
    """Change the API, then: python -m argus.api.contract --write (refused when the change breaks clients)."""
    committed, now = contract.load(), contract.current()
    assert contract.breaking(committed, now) == []
    assert now == committed, "The API changed: write the contract with python -m argus.api.contract --write"


OLD = {"format": contract.FORMAT, "operations": {
    "GET /api/things": {"params": {"query:limit": {"required": False, "type": "integer"},
                                   "query:sort": {"required": False, "type": {"enum": ["name", "date"]}}},
                        "responses": {"200": {"object": {"items": {"array": {"object": {"id": "string",
                                                                                       "kind": {"enum": ["a"]}},
                                                                            "required": ["id"]}},
                                                         "next": {"nullable": "string"}}, "required": []}}},
    "POST /api/things": {"params": {}, "responses": {"201": "object"},
                         "body": {"required": True, "media": "application/json",
                                  "schema": {"object": {"name": "string", "note": "string"}, "required": ["name"]}}},
}}  # fmt: skip


def _changed(edit):
    new = copy.deepcopy(OLD)
    edit(new["operations"])
    return contract.breaking(OLD, new)


def test_breaking_changes_are_named():
    ops = "operations"
    assert contract.breaking(OLD, copy.deepcopy(OLD)) == []
    assert _changed(lambda o: o.pop("POST /api/things")) == ["POST /api/things: removed"]
    assert _changed(lambda o: o["GET /api/things"]["params"]["query:limit"].update(required=True)) == [
        "GET /api/things: parameter query:limit is newly required"
    ]
    assert _changed(lambda o: o["GET /api/things"]["params"].update({"query:q": {"required": True, "type": "string"}}))
    assert _changed(lambda o: o["GET /api/things"]["params"]["query:limit"].update(type="string")) == [
        'GET /api/things: parameter query:limit: type changed from "integer" to "string"'
    ]
    assert _changed(lambda o: o["GET /api/things"]["params"]["query:sort"].update(type={"enum": ["name"]})) == [
        "GET /api/things: parameter query:sort: no longer accepts 'date'"
    ]
    assert _changed(lambda o: o["POST /api/things"]["body"]["schema"]["required"].append("note")) == [
        "POST /api/things: body.note: newly required"
    ]
    assert _changed(
        lambda o: o["GET /api/things"]["responses"]["200"]["object"]["items"]["array"]["object"].pop("id")
    ) == ["GET /api/things → 200.items[].id: removed from the response"]
    assert _changed(lambda o: o["POST /api/things"].update(responses={"200": "object"})) == [
        "POST /api/things: answers ['200'], was ['201']"
    ]
    assert _changed(lambda o: o["POST /api/things"]["body"].update(media="multipart/form-data"))
    del ops


def test_additions_are_not_breaking():
    def grow(o):
        o["GET /api/things"]["params"]["query:q"] = {"required": False, "type": "string"}
        o["GET /api/things"]["params"]["query:sort"]["type"] = {"enum": ["date", "name", "size"]}
        item = o["GET /api/things"]["responses"]["200"]["object"]["items"]["array"]["object"]
        item["extra"] = "integer"
        item["kind"] = {"enum": ["a", "b"]}  # a response may gain values
        o["POST /api/things"]["body"]["schema"]["object"]["tags"] = {"array": "string"}
        o["POST /api/things"]["responses"]["201"] = {"object": {"id": "string"}, "required": ["id"]}
        o["GET /api/other"] = {"params": {}, "responses": {"200": "any"}}
        o["GET /api/things"]["params"]["query:limit"]["type"] = "number"  # wider

    assert _changed(grow) == []


def test_writing_a_breaking_contract_needs_saying_so(tmp_path, monkeypatch, capsys):
    path = tmp_path / "contract.json"
    monkeypatch.setattr(contract, "PATH", path)
    now = {"format": contract.FORMAT, "operations": {"GET /api/x": {"params": {}, "responses": {"200": "any"}}}}
    monkeypatch.setattr(contract, "current", lambda: now)
    assert contract.main(["--write"]) == 0 and contract.load(path) == now
    assert contract.main([]) == 0
    monkeypatch.setattr(contract, "current", lambda: {"format": contract.FORMAT, "operations": {}})
    assert contract.main([]) == 1 and "BREAKING  GET /api/x: removed" in capsys.readouterr().err
    assert contract.main(["--write"]) == 1 and contract.load(path) == now
    assert contract.main(["--write", "--allow-breaking"]) == 0 and contract.load(path)["operations"] == {}
    monkeypatch.setattr(contract, "current", lambda: now)
    assert contract.main([]) == 1  # an addition: write it first


def test_the_openapi_document_describes_the_conventions(client):
    paths = client.get("/openapi.json").json()["paths"]
    names = lambda op: {p["name"] for p in op.get("parameters", [])}  # noqa: E731
    assert "Idempotency-Key" in names(paths["/api/cases"]["post"])
    assert "Idempotency-Key" not in names(paths["/api/keys"]["post"])  # hands out a secret
    assert "If-Match" in names(paths["/api/cases/{case_id}"]["patch"])
    assert paths["/api/cases"]["get"]["x-argus-successor"] == "/api/v2/cases"
    assert paths["/api/cases"]["get"]["deprecated"] is True  # from 2.0.0, by default
    assert "deprecated" not in paths["/api/v2/cases"]["get"]


# ---------------------------------------------------------------------------- Idempotency-Key
def test_a_retried_write_with_the_same_key_happens_once(client):
    key = {"Idempotency-Key": "case-7f3a"}
    first = client.post("/api/cases", json=_case_body(), headers=key)
    assert first.status_code == 201 and "idempotent-replayed" not in first.headers
    again = client.post("/api/cases", json=_case_body(), headers=key)
    assert again.status_code == 201 and again.headers["idempotent-replayed"] == "true"
    assert again.json() == first.json() and _count(client) == 1
    assert client.post("/api/cases", json=_case_body(), headers={"Idempotency-Key": '"case-other"'}).status_code == 201
    assert _count(client) == 2


def test_the_same_key_for_a_different_request_is_refused(client):
    key = {"Idempotency-Key": "k-1"}
    assert client.post("/api/cases", json=_case_body(), headers=key).status_code == 201
    r = client.post("/api/cases", json=_case_body(title="Another"), headers=key)
    assert r.status_code == 422 and "different request" in r.json()["detail"]
    r = client.post("/api/v2/entities/x/merge", json={"into": "y"}, headers=key)
    assert r.status_code == 422 and r.headers["content-type"] == "application/problem+json"
    assert r.json()["status"] == 422 and r.json()["instance"] == "/api/v2/entities/x/merge"


def test_keys_belong_to_the_credential_that_sent_them(client):
    other = client.post("/api/keys", json={"name": "robot", "role": "admin"}).json()["key"]
    key = {"Idempotency-Key": "shared-name"}
    mine = client.post("/api/cases", json=_case_body(), headers=key).json()
    theirs = client.post("/api/cases", json=_case_body(), headers={**key, "Authorization": f"Bearer {other}"})
    assert (
        theirs.status_code == 201 and "idempotent-replayed" not in theirs.headers and theirs.json()["id"] != mine["id"]
    )


def test_refusals_are_kept_and_server_errors_are_not(client, monkeypatch):
    key = {"Idempotency-Key": "bad-1"}
    bad = client.post("/api/cases", json={"title": "no purpose"}, headers=key)
    assert bad.status_code == 422
    again = client.post("/api/cases", json={"title": "no purpose"}, headers=key)
    assert again.status_code == 422 and again.headers["idempotent-replayed"] == "true"

    calls = []

    async def broken(*args, **kwargs):
        calls.append(1)
        raise RuntimeError("database down")

    monkeypatch.setattr(client.app.state.cases, "create", broken)
    key = {"Idempotency-Key": "boom-1"}
    for _ in range(2):
        with pytest.raises(RuntimeError):  # the test client re-raises what the server answers 500 for
            client.post("/api/cases", json=_case_body(), headers=key)
    assert len(calls) == 2  # not kept: the retry ran again


def test_a_key_still_running_is_a_conflict_until_it_goes_stale(client):
    from argus.api.http_contract import hashlib  # the same hashing the middleware uses

    scope_hash = hashlib.sha256(client.headers["Authorization"].encode()).hexdigest()
    row_id = hashlib.sha256(f"{scope_hash}\nbusy".encode()).hexdigest()
    body = json.dumps(_case_body()).encode()
    fingerprint = hashlib.sha256(b"POST /api/cases?\n" + body).hexdigest()

    async def running(created):
        async with client.app.state.db.session() as s, s.begin():
            s.add(IdempotencyKeyRow(id=row_id, fingerprint=fingerprint, status=None, headers=[], body=None,
                                    created_at=created))  # fmt: skip

    client.portal.call(running, datetime.now(UTC))
    headers = {"Idempotency-Key": "busy", "Content-Type": "application/json"}
    r = client.post("/api/cases", content=body, headers=headers)
    assert r.status_code == 409 and r.headers["retry-after"] == "1"

    async def age():
        async with client.app.state.db.session() as s, s.begin():
            row = await s.get(IdempotencyKeyRow, row_id)
            row.created_at = datetime.now(UTC) - STALE - timedelta(seconds=5)

    client.portal.call(age)
    assert client.post("/api/cases", content=body, headers=headers).status_code == 201


def test_keys_expire_after_a_day(client):
    key = {"Idempotency-Key": "old-1"}
    client.post("/api/cases", json=_case_body(), headers=key)

    async def age():
        async with client.app.state.db.session() as s, s.begin():
            for row in (await s.execute(IdempotencyKeyRow.__table__.select())).all():
                await s.execute(IdempotencyKeyRow.__table__.update().where(IdempotencyKeyRow.id == row.id)
                                .values(created_at=datetime.now(UTC) - KEEP - timedelta(minutes=1)))  # fmt: skip

    client.portal.call(age)
    r = client.post("/api/cases", json=_case_body(), headers=key)
    assert r.status_code == 201 and "idempotent-replayed" not in r.headers and _count(client) == 2


def test_secret_issuing_routes_and_anonymous_requests_ignore_the_key(client):
    key = {"Idempotency-Key": "keys-1"}
    one = client.post("/api/keys", json={"name": "a", "role": "viewer"}, headers=key).json()
    two = client.post("/api/keys", json={"name": "a", "role": "viewer"}, headers=key).json()
    assert one["key"] != two["key"]  # nothing secret is ever stored for replay

    async def stored():
        async with client.app.state.db.session() as s:
            return (await s.execute(IdempotencyKeyRow.__table__.select())).all()

    assert client.portal.call(stored) == []
    assert client.post("/api/cases", json=_case_body(), headers={"Idempotency-Key": "a b"}).status_code == 400
    assert client.post("/api/cases", json=_case_body(), headers={"Idempotency-Key": "x" * 256}).status_code == 400


# ---------------------------------------------------------------------------- ETag, If-None-Match, If-Match
def test_reads_carry_an_etag_and_answer_304_while_unchanged(client):
    first = client.get("/api/cases")
    tag = first.headers["etag"]
    assert tag == etag_of(first.content)
    same = client.get("/api/cases", headers={"If-None-Match": tag})
    assert same.status_code == 304 and same.content == b"" and same.headers["etag"] == tag
    assert client.get("/api/cases", headers={"If-None-Match": f'"other", W/{tag}'}).status_code == 304
    client.post("/api/cases", json=_case_body())
    changed = client.get("/api/cases", headers={"If-None-Match": tag})
    assert changed.status_code == 200 and changed.headers["etag"] != tag


def test_a_write_with_a_stale_etag_is_refused(client):
    case = client.post("/api/cases", json=_case_body()).json()
    path = f"/api/cases/{case['id']}"
    tag = client.get(path).headers["etag"]
    ok = client.patch(path, json={"summary": "first edit"}, headers={"If-Match": tag})
    assert ok.status_code == 200
    stale = client.patch(path, json={"summary": "second edit"}, headers={"If-Match": tag})
    assert stale.status_code == 412 and "changed since you read it" in stale.json()["detail"]
    assert stale.headers["etag"] == client.get(path).headers["etag"]
    assert client.get(path).json()["summary"] == "first edit"
    assert client.patch(path, json={"summary": "any"}, headers={"If-Match": "*"}).status_code == 200
    missing = client.patch("/api/cases/case_missing", json={"summary": "x"}, headers={"If-Match": "*"})
    assert missing.status_code == 412 and "doesn't exist" in missing.json()["detail"]


def test_streamed_answers_pass_through_untouched():
    """A stream is sent as it is made (no buffering, no ETag)."""
    sent = []

    async def streaming_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        for part in (b"[1,", b"2]"):
            await send({"type": "http.response.body", "body": part, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    class Settings:
        api_v1_deprecated = api_v1_sunset = None

    async def run():
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        middleware = HttpContractMiddleware(streaming_app, settings=lambda: Settings())
        await middleware({"type": "http", "method": "GET", "path": "/api/stream", "headers": []}, receive, send)

    asyncio.run(run())
    bodies = [m.get("body") for m in sent if m["type"] == "http.response.body"]
    assert bodies == [b"[1,", b"2]", b""]
    assert all(k != b"etag" for k, _ in sent[0]["headers"])

    sent.clear()
    events = []

    async def event_stream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
        events.append(len(sent))  # the headers are out before the first event is ready
        await send({"type": "http.response.body", "body": b"data: 1\n\n", "more_body": False})

    async def run_events():
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        middleware = HttpContractMiddleware(event_stream, settings=lambda: Settings())
        await middleware({"type": "http", "method": "GET", "path": "/api/events", "headers": []}, receive, send)

    asyncio.run(run_events())
    assert events == [1] and sent[1]["body"] == b"data: 1\n\n"


# ---------------------------------------------------------------------------- successors and deprecation
def test_v1_routes_name_their_successor_and_are_deprecated_by_default(make_client):
    dated = make_client()  # 2.0.0: deprecated on 1 January 2027, sunset on 1 January 2028
    r = dated.get("/api/investigations")
    assert r.headers["deprecation"] == "@1798761600"
    assert r.headers["sunset"] == "Sat, 01 Jan 2028 00:00:00 GMT"
    assert r.headers["link"] == '</api/v2/investigations>; rel="successor-version"'
    assert not {"link", "deprecation", "sunset"} & set(dated.get("/api/v2/cases").headers)
    dated.app.openapi_schema = None
    try:
        assert dated.get("/openapi.json").json()["paths"]["/api/investigations"]["get"]["deprecated"] is True
    finally:
        dated.app.openapi_schema = None

    plain = make_client(api_v1_deprecated="", api_v1_sunset="")  # empty: no dates, only the successor
    r = plain.get("/api/cases")
    assert r.headers["link"] == '</api/v2/cases>; rel="successor-version"'
    assert "deprecation" not in r.headers and "sunset" not in r.headers
    plain.app.openapi_schema = None
    try:
        assert "deprecated" not in plain.get("/openapi.json").json()["paths"]["/api/cases"]["get"]
    finally:
        plain.app.openapi_schema = None


def test_problem_details_when_asked_for(client):
    r = client.post("/api/cases", json=_case_body(), headers={"Idempotency-Key": "a b",
                                                              "Accept": "application/problem+json"})  # fmt: skip
    assert r.status_code == 400 and r.headers["content-type"] == "application/problem+json"
    assert r.json()["title"] == "Bad Request" and r.json()["status"] == 400


@pytest.mark.parametrize("method", ["put", "delete"])
def test_if_match_applies_to_every_write_method(client, method):
    case = client.post("/api/cases", json=_case_body()).json()
    r = getattr(client, method)(f"/api/cases/{case['id']}", headers={"If-Match": '"nope"'})
    assert r.status_code == 412


# ---------------------------------------------------------------------------- the Python client
def _client(c):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
    from argus_client import ArgusClient

    return ArgusClient("", api_key=ADMIN_KEY, http=c, max_wait=0)


def test_the_python_client_retries_writes_once_and_refuses_stale_edits(client, monkeypatch):
    argus = _client(client)
    from argus_client import PreconditionFailed

    sent = []
    real = client.request
    lost = {"once": True}

    def flaky(method, url, **kwargs):
        sent.append((method, (kwargs.get("headers") or {}).get("Idempotency-Key")))
        answer = real(method, url, **kwargs)
        if method == "POST" and lost.pop("once", False):
            raise httpx.ReadTimeout("the answer was lost on the way back")
        return answer

    monkeypatch.setattr(client, "request", flaky)
    case = argus.post("/api/cases", _case_body())
    posts = [k for m, k in sent if m == "POST"]
    assert len(posts) == 2 and posts[0] == posts[1] and posts[0]  # one key, kept across the retry
    assert _count(client) == 1 and case["id"]

    path = f"/api/cases/{case['id']}"
    tag = client.get(path).headers["etag"]
    argus.request("PATCH", path, json={"summary": "mine"}, if_match=tag)
    with pytest.raises(PreconditionFailed):
        argus.request("PATCH", path, json={"summary": "theirs"}, if_match=tag)
