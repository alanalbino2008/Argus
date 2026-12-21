"""1.207.0: API v2 (stable from 2.0.0): cursor pages, problem-details errors, the version header."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from argus.api import v2
from argus.storage.db import CaseRow, InvestigationRow
from tests.test_cases import new_case


def seed_investigations(client, n: int, *, same_time: int = 0) -> list[str]:
    """``n`` scans a minute apart (newest last); the last ``same_time`` share one creation time."""
    start = datetime(2026, 12, 1, tzinfo=UTC)
    ids = []

    async def add() -> None:
        async with client.app.state.db.session() as s, s.begin():
            for i in range(n):
                at = start + timedelta(minutes=min(i, n - same_time))
                s.add(InvestigationRow(id=f"inv_{i:03d}", workspace_id="ws_default", target=f"t{i}.example",
                                       target_type="domain", status="completed" if i % 2 else "failed",
                                       created_at=at, node_count=i, edge_count=0, data={}))  # fmt: skip
                ids.append(f"inv_{i:03d}")

    client.portal.call(add)
    return ids


def walk(client, url: str) -> list[dict]:
    """Every page, repeating the query (filters, limit) with each cursor, as a caller does."""
    path, _, query = url.partition("?")
    params = dict(p.split("=", 1) for p in query.split("&") if p)
    items, cursor = [], None
    while True:
        r = client.get(path, params={**params, **({"cursor": cursor} if cursor else {})})
        assert r.status_code == 200 and r.headers["Argus-API-Version"] == "2", r.text
        body = r.json()
        items += body["data"]
        cursor = body["next_cursor"]
        if not cursor:
            return items


def test_the_index(client):
    r = client.get("/api/v2")
    assert r.status_code == 200 and r.headers["Argus-API-Version"] == "2"
    assert r.json()["status"] == "stable" and r.json()["resources"]["cases"] == "/api/v2/cases"


def test_investigations_come_in_cursor_pages(client):
    ids = seed_investigations(client, 23, same_time=4)
    first = client.get("/api/v2/investigations", params={"limit": 10}).json()
    assert len(first["data"]) == 10 and first["next_cursor"]
    seen = walk(client, "/api/v2/investigations?limit=10")
    assert [i["id"] for i in seen] == sorted(ids, reverse=True)  # every scan once, newest first, ties by id
    assert seen[0] == {"id": "inv_022", "target": "t22.example", "target_type": "domain", "status": "failed",
                       "created_at": seen[0]["created_at"], "completed_at": None, "entities": 22, "links": 0}  # fmt: skip

    # A scan started while paging doesn't shift the pages: the next page carries on from where it was.
    second = client.get("/api/v2/investigations", params={"limit": 10, "cursor": first["next_cursor"]}).json()

    async def newer() -> None:
        async with client.app.state.db.session() as s, s.begin():
            s.add(InvestigationRow(id="inv_new", workspace_id="ws_default", target="new.example", target_type="domain",
                                   status="running", created_at=datetime(2027, 1, 1, tzinfo=UTC), data={}))  # fmt: skip

    client.portal.call(newer)
    again = client.get("/api/v2/investigations", params={"limit": 10, "cursor": first["next_cursor"]}).json()
    assert again == second
    failed = walk(client, "/api/v2/investigations?status=failed&limit=4")
    assert {i["status"] for i in failed} == {"failed"} and len(failed) == 12


def test_cases_leave_out_restricted_ones(client):
    for i in range(7):
        assert new_case(client, title=f"Case {i}").status_code == 201

    async def restrict() -> None:  # four restricted cases someone else opened: this caller isn't on them
        async with client.app.state.db.session() as s, s.begin():
            for i, row in enumerate((await s.execute(CaseRow.__table__.select())).all()):
                if i % 2 == 0:
                    case = await s.get(CaseRow, row.id)
                    case.restricted, case.created_by, case.members = True, "someone-else", []

    client.portal.call(restrict)
    listed = walk(client, "/api/v2/cases?limit=2")
    assert len(listed) == 3 and len({c["id"] for c in listed}) == 3
    assert all(not c["restricted"] for c in listed)
    assert [c["created_at"] for c in listed] == sorted((c["created_at"] for c in listed), reverse=True)


def test_errors_are_problem_details(client):
    bad = client.get("/api/v2/investigations", params={"cursor": "not-a-cursor"})
    assert bad.status_code == 400 and bad.headers["content-type"] == "application/problem+json"
    assert bad.json() == {"type": "about:blank", "title": "Bad request", "status": 400,
                          "detail": "The cursor isn't one Argus gave: start again without it",
                          "instance": "/api/v2/investigations"}  # fmt: skip
    invalid = client.get("/api/v2/cases", params={"limit": 0})
    assert invalid.status_code == 422 and invalid.headers["content-type"] == "application/problem+json"
    assert invalid.json()["errors"][0]["field"] == "limit"
    missing = client.get("/api/v2/nothing-here")
    assert missing.status_code == 404 and missing.json()["title"] == "Not found"
    anonymous = client.get("/api/v2/cases", headers={"Authorization": ""})
    assert anonymous.status_code == 401 and anonymous.json()["status"] == 401
    assert anonymous.headers["Argus-API-Version"] == "2"
    # v1 keeps its own error shape.
    v1 = client.get("/api/cases/nope")
    assert v1.headers["content-type"] == "application/json" and "detail" in v1.json() and "type" not in v1.json()
    lookalike = client.get("/api/v2x")  # only /api/v2 and what is under it
    assert lookalike.status_code == 404 and lookalike.headers["content-type"] == "application/json"


def test_a_cursor_round_trips():
    at = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    assert v2.decode_cursor(v2.encode_cursor(at, "case_1")) == (at, "case_1")
    assert asyncio.iscoroutinefunction(v2.cases)
