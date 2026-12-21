"""Lookups across cases in the knowledge graph, with need-to-know (1.210.0)."""

from __future__ import annotations

import pytest
from sqlalchemy import delete, select

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType
from argus.knowledge import access
from argus.storage.db import CaseScanRow
from tests.test_api_v2 import walk
from tests.test_cases import keys, new_case
from tests.test_knowledge_graph import WHEN, _graph, _scan


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", monitors_enabled="false", notifications_enabled="false",
                       report_schedules_enabled="false")  # fmt: skip


def _ingest(client, inv: str, graph: IntelligenceGraph) -> None:
    app = client.app

    async def go() -> None:
        await _scan(app.state.db, inv, graph)
        await app.state.knowledge.ingest("ws_default", inv, await app.state.repo.load_graph(inv))

    client.portal.call(go)


def _with_phone(email: str) -> IntelligenceGraph:
    graph = _graph(email=email)
    phone = Entity.create(EntityType.PHONE, "+44 20 7946 0000", source_module="numverify")
    phone.first_seen = WHEN
    graph.add_entity(phone)
    return graph


def _add_scan(client, case_id: str, inv: str) -> dict:
    r = client.post(f"/api/cases/{case_id}/items", json={"kind": "scan", "data": {"investigation_id": inv}})
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def world(client):
    """Three scans that found Alice's email. inv_open is in an open case; inv_secret, which also found a phone
    number nobody else did, is in a restricted case Jo isn't on; inv_loose is in no case."""
    _ingest(client, "inv_open", _graph(email="alice@example.com"))
    _ingest(client, "inv_secret", _with_phone("ALICE@Example.com"))
    _ingest(client, "inv_loose", _graph(email="Alice@example.com "))
    open_case = new_case(client, title="Fake charity").json()
    secret = new_case(client, title="Source: insider", restricted=True).json()
    _add_scan(client, open_case["id"], "inv_open")
    item = _add_scan(client, secret["id"], "inv_secret")
    as_jo, _as_vic = keys(client)
    return {"open": open_case, "secret": secret, "secret_item": item, "jo": as_jo}


def walk_as(client, url: str, headers: dict) -> list[dict]:
    path, _, query = url.partition("?")
    params, items, cursor = dict(p.split("=", 1) for p in query.split("&") if p), [], None
    while True:
        body = client.get(path, params={**params, **({"cursor": cursor} if cursor else {})}, headers=headers).json()
        items += body["data"]
        if not (cursor := body["next_cursor"]):
            return items


def _seen(client, headers=None, value="ALICE@EXAMPLE.COM", inv="inv_open", kind="email"):
    r = client.get("/api/knowledge/sightings", params={"type": kind, "value": value, "investigation_id": inv},
                   headers=headers or {})  # fmt: skip
    assert r.status_code == 200, r.text
    return r.json()


def test_other_scans_are_found_by_any_spelling_with_their_cases(client, world):
    seen = _seen(client)
    assert seen["enabled"] and seen["total"] == 2
    by_scan = {x["investigation_id"]: x for x in seen["scans"]}
    assert set(by_scan) == {"inv_secret", "inv_loose"}  # not the scan being looked at
    assert by_scan["inv_secret"]["cases"] == [{"id": world["secret"]["id"], "title": "Source: insider",
                                               "restricted": True}]  # fmt: skip
    assert by_scan["inv_loose"]["cases"] == []
    assert by_scan["inv_secret"]["sources"] == ["companies_house", "hibp"] and by_scan["inv_secret"]["shared"]
    assert by_scan["inv_secret"]["target"] == "acme.example" and by_scan["inv_secret"]["claims"] == 2


def test_restricted_cases_stay_need_to_know(client, world):
    jo = world["jo"]
    seen = _seen(client, jo)
    assert [x["investigation_id"] for x in seen["scans"]] == ["inv_loose"] and seen["total"] == 1

    # The phone number only the restricted case's scan found: "not found" for Jo, as if it didn't exist.
    assert _seen(client, jo, value="+442079460000", kind="phone", inv="")["scans"] == []
    assert client.get("/api/v2/entities", params={"type": "phone", "value": "020 7946 0000"},
                      headers=jo).json()["data"] == []  # fmt: skip
    [phone] = client.get("/api/v2/entities", params={"type": "phone", "value": "+44 20 7946 0000"}).json()["data"]
    for url in (f"/api/v2/entities/{phone['id']}", f"/api/v2/entities/{phone['id']}/claims"):
        r = client.get(url, headers=jo)
        assert r.status_code == 404 and r.headers["content-type"] == "application/problem+json"
        assert client.get(url).status_code == 200  # the case's owner sees it

    # Alice's email: Jo sees two scans' claims, the owner three; neither count gives the other scan away.
    [mine] = client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"}).json()["data"]
    [jos] = client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"},
                       headers=jo).json()["data"]  # fmt: skip
    assert (
        mine["id"] == jos["id"]
        and (mine["scans"], jos["scans"]) == (3, 2)
        and (mine["claims"], jos["claims"]) == (6, 4)
    )
    detail = client.get(f"/api/v2/entities/{jos['id']}", headers=jo).json()
    assert {s["id"] for s in detail["found_in"]} == {"inv_open", "inv_loose"}
    assert [c["title"] for c in detail["cases"]] == ["Fake charity"]
    assert {c["scan"]["id"] for c in walk_as(client, f"/api/v2/entities/{jos['id']}/claims?limit=3", jo)} == {
        "inv_open", "inv_loose"}  # fmt: skip

    # On the case: Jo sees all of it.
    assert client.patch(f"/api/cases/{world['secret']['id']}", json={"members": ["jo"]}).status_code == 200
    assert len(_seen(client, jo)["scans"]) == 2
    assert client.get(f"/api/v2/entities/{phone['id']}", headers=jo).status_code == 200


def test_a_scan_in_a_restricted_case_is_hidden_even_if_also_in_an_open_one(client, world):
    _add_scan(client, world["open"]["id"], "inv_secret")
    assert [x["investigation_id"] for x in _seen(client, world["jo"])["scans"]] == ["inv_loose"]
    # Taken out of the restricted case, it's an open case's scan again.
    item = world["secret_item"]
    assert client.delete(f"/api/cases/{world['secret']['id']}/items/{item['id']}").status_code in (200, 204)
    found = {x["investigation_id"]: x for x in _seen(client, world["jo"])["scans"]}
    assert set(found) == {"inv_secret", "inv_loose"}
    assert [c["title"] for c in found["inv_secret"]["cases"]] == ["Fake charity"]


def test_cases_from_before_are_mapped_before_anything_is_answered(client, world):
    """Scans added to cases before 1.210.0 have no plain mapping yet: it's filled before the first answer."""
    db = client.app.state.db

    async def wipe() -> None:
        async with db.session() as s, s.begin():
            await s.execute(delete(CaseScanRow))
        access.forget(db)

    client.portal.call(wipe)
    assert [x["investigation_id"] for x in _seen(client, world["jo"])["scans"]] == ["inv_loose"]

    async def mapped() -> set[str]:
        async with db.session() as s:
            return set((await s.scalars(select(CaseScanRow.investigation_id))).all())

    assert client.portal.call(mapped) == {"inv_open", "inv_secret"}


def test_claims_page_by_page_with_the_other_end_of_each_link(client, world):
    [alice] = client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"}).json()["data"]
    claims = walk(client, f"/api/v2/entities/{alice['id']}/claims?limit=4")
    assert len(claims) == 6 and len({c["id"] for c in claims}) == 6
    assert {c["scan"]["id"] for c in claims} == {"inv_open", "inv_secret", "inv_loose"}
    links = [c for c in claims if c["kind"] == "link"]
    assert {c["predicate"] for c in links} == {"BELONGS_TO"} and len(links) == 3
    assert all(c["direction"] == "out" and c["other"]["type"] == "person" for c in links)
    assert all(c["reliability"] == "D" and c["source"] == "hibp" for c in claims if c["kind"] == "seen")
    in_case = next(c for c in claims if c["scan"]["id"] == "inv_open")
    assert [x["title"] for x in in_case["scan"]["cases"]] == ["Fake charity"]
    # The whole list, paged, newest first.
    every = walk(client, "/api/v2/entities?limit=2")
    assert len(every) == len({e["id"] for e in every}) >= 4
    assert client.get("/api/v2").json()["resources"]["entities"] == "/api/v2/entities"


def test_names_are_listed_per_scan_and_marked_as_names(client, world):
    seen = _seen(client, value="alice smith", kind="person")
    assert {x["investigation_id"] for x in seen["scans"]} == {"inv_secret", "inv_loose"}
    assert not any(x["shared"] for x in seen["scans"])
    people = client.get("/api/v2/entities", params={"type": "person", "value": "Alice Smith"}).json()["data"]
    assert len(people) == 3 and not any(p["shared"] for p in people)


def test_other_workspaces_and_bad_input(client, world):
    [alice] = client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"}).json()["data"]
    client.post("/api/workspaces", json={"name": "Other"})
    other = {"X-Argus-Workspace": "other"}
    assert client.get(f"/api/v2/entities/{alice['id']}", headers=other).status_code == 404
    assert client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"},
                      headers=other).json()["data"] == []  # fmt: skip
    assert _seen(client, other)["scans"] == []
    assert client.get("/api/v2/entities", params={"value": "x"}).status_code == 422  # a value needs its type
    assert client.get("/api/v2/entities", params={"type": "spaceship"}).status_code == 422
    assert client.get("/api/v2/entities", params={"type": "email", "value": "   "}).json()["data"] == []


def test_while_off_the_view_keeps_v1s_search(make_client):
    client = make_client(knowledge_graph="false")
    r = client.get("/api/knowledge/sightings", params={"type": "email", "value": "a@example.com"})
    assert r.json() == {"enabled": False, "scans": [], "total": 0}
    off = client.get("/api/v2/entities")
    assert off.status_code == 404 and "ARGUS_KNOWLEDGE_GRAPH" in off.json()["detail"]
