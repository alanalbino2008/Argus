"""The knowledge graph's change feed (1.213.0): what's new since you last looked."""

from __future__ import annotations

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Relation, RelationType
from tests.test_cases import keys, new_case
from tests.test_knowledge_access import _add_scan, _ingest
from tests.test_knowledge_aql import _officer
from tests.test_knowledge_graph import WHEN


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", monitors_enabled="false", notifications_enabled="false",
                       report_schedules_enabled="false")  # fmt: skip


def _hosting(until: str | None = None) -> IntelligenceGraph:
    g = IntelligenceGraph()
    site = Entity.create(EntityType.DOMAIN, "acme.example", source_module="whois")
    host = Entity.create(EntityType.IP_ADDRESS, "192.0.2.10", source_module="dns")
    for e in (site, host):
        e.first_seen = WHEN
        g.add_entity(e)
    dates = {"since": "2019", **({"until": until} if until else {})}
    g.add_relation(Relation.create(site.id, host.id, RelationType.RESOLVES_TO, metadata=dates))
    return g


def changes(client, url: str = "/api/v2/changes", headers: dict | None = None, **params) -> dict:
    r = client.get(url, params=params, headers=headers or {})
    assert r.status_code == 200, r.text
    return r.json()


def said(body: dict) -> list[tuple[str, str]]:
    """(change, what) for each item: an entity's label, or a link as "from TYPE to"."""
    out = []
    for x in body["data"]:
        what = x["entity"]["label"]
        if x["kind"] == "link":
            what = f"{what} {x['link']['type']} {x['link']['to']['label']}"
        out.append((x["change"], what))
    return out


def test_new_then_only_what_is_new(client):
    _ingest(client, "inv_a", _officer("Alice Smith", "alice@example.com", appointed="2004"))
    first = changes(client)
    assert {c for c, _ in said(first)} == {"new"} and ("new", "alice@example.com") in said(first)
    assert ("new", "Alice Smith OFFICER_OF Acme Ltd") in said(first)
    cursor = first["next_cursor"]
    assert changes(client, cursor=cursor)["data"] == []  # nothing since

    _ingest(client, "inv_b", _officer("Bob Jones", "bob@example.com", appointed="2015", also="Alice@Example.com"))
    since = changes(client, cursor=cursor)
    assert ("new", "bob@example.com") in said(since) and ("new", "Bob Jones") in said(since)
    assert not any(what == "alice@example.com" for _, what in said(since))  # known already: left out
    everything = changes(client, cursor=cursor, include="all")
    assert ("again", "alice@example.com") in said(everything)
    assert changes(client, cursor=since["next_cursor"])["data"] == []


def test_a_link_that_ended(client):
    _ingest(client, "inv_1", _hosting())
    _ingest(client, "inv_2", _hosting(until="2021-06"))
    _ingest(client, "inv_3", _hosting(until="2021-06"))
    links = [(c, w) for c, w in said(changes(client, include="all")) if "RESOLVES_TO" in w]
    assert [c for c, _ in links] == ["new", "ended", "again"]
    ended = [x for x in changes(client)["data"] if x["change"] == "ended"]
    assert ended[0]["link"]["valid_to"] == "2021-06" and ended[0]["source"] == "dns"


def test_one_entity_and_paging(client):
    _ingest(client, "inv_1", _hosting())
    _ingest(client, "inv_a", _officer("Alice Smith", "alice@example.com", appointed="2004"))
    [ip] = client.get("/api/v2/entities", params={"type": "ip_address", "value": "192.0.2.10"}).json()["data"]
    mine = said(changes(client, f"/api/v2/entities/{ip['id']}/changes"))
    assert sorted(mine) == [("new", "192.0.2.10"), ("new", "acme.example RESOLVES_TO 192.0.2.10")]  # one scan: one time
    seen, cursor = [], None
    while True:  # a page at a time: each change once
        body = changes(client, limit=1, **({"cursor": cursor} if cursor else {}))
        if not body["data"]:
            break
        seen += [x["id"] for x in body["data"]]
        cursor = body["next_cursor"]
    assert len(seen) == len(set(seen)) == len(changes(client, limit=200)["data"])
    assert changes(client, type="email")["data"][0]["entity"]["label"] == "alice@example.com"


def test_from_now(client):
    _ingest(client, "inv_1", _hosting())
    start = changes(client, since="now")
    assert start["data"] == [] and start["next_cursor"]
    _ingest(client, "inv_a", _officer("Alice Smith", "alice@example.com", appointed="2004"))
    assert ("new", "alice@example.com") in said(changes(client, cursor=start["next_cursor"]))
    assert client.get("/api/v2/changes", params={"since": "yesterday"}).status_code == 400
    assert client.get("/api/v2/changes", params={"include": "everything"}).status_code == 422


def test_need_to_know(client):
    _ingest(client, "inv_secret", _officer("Alice Smith", "alice@example.com", appointed="2004"))
    _ingest(client, "inv_open", _officer("Bob Jones", "bob@example.com", appointed="2015", also="alice@example.com"))
    secret = new_case(client, title="Source: insider", restricted=True).json()
    _add_scan(client, secret["id"], "inv_secret")
    jo, _vic = keys(client)
    theirs = said(changes(client, headers=jo, include="all"))
    assert ("new", "alice@example.com") in theirs  # first as far as Jo can see
    assert not any("Alice Smith" in what for _, what in theirs)
    assert ("again", "alice@example.com") in said(changes(client, include="all"))  # the owner sees the first
    [person] = client.get("/api/v2/entities", params={"type": "person", "value": "Alice Smith"}).json()["data"]
    assert client.get(f"/api/v2/entities/{person['id']}/changes", headers=jo).status_code == 404


def test_off_when_the_graph_is_off(make_client):
    off = make_client(
        monitors_enabled="false",
        notifications_enabled="false",
        report_schedules_enabled="false",
        knowledge_graph="false",
    )
    assert off.get("/api/v2/changes").status_code == 404


def test_merged_entities_are_one(client):
    _ingest(client, "inv_a", _officer("Alice Smith", "alice@example.com", appointed="2004"))
    _ingest(client, "inv_b", _officer("Bob Jones", "bob@example.com", appointed="2015", also="alice@example.com"))
    people = {p["label"]: p["id"] for p in client.get("/api/v2/entities", params={"type": "person"}).json()["data"]}
    assert ("new", "Bob Jones") in said(changes(client))
    assert client.post(f"/api/v2/entities/{people['Bob Jones']}/merge",
                       json={"into": people["Alice Smith"]}).status_code == 201  # fmt: skip
    after = said(changes(client, include="all"))
    assert ("again", "Alice Smith") in after and not any(what == "Bob Jones" for _, what in after)
