"""Matching in the knowledge graph: suggestions, merges with undo, "not the same", review items (1.211.0)."""

from __future__ import annotations

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Relation, RelationType
from argus.knowledge import review
from tests.test_cases import keys, new_case
from tests.test_knowledge_access import _add_scan, _ingest
from tests.test_knowledge_graph import WHEN


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", monitors_enabled="false", notifications_enabled="false",
                       report_schedules_enabled="false")  # fmt: skip


def _person(name: str, email: str, *, appointed: str = "2004-05-01", born: str | None = None,
            company: str = "Acme Ltd") -> IntelligenceGraph:  # fmt: skip
    graph = IntelligenceGraph()
    mail = Entity.create(EntityType.EMAIL, email, source_module="hibp")
    who = Entity.create(EntityType.PERSON, name, source_module="companies_house",
                        metadata={"date_of_birth": born} if born else {})  # fmt: skip
    firm = Entity.create(EntityType.ORGANIZATION, company, source_module="companies_house")
    for e in (mail, who, firm):
        e.first_seen = WHEN
        graph.add_entity(e)
    graph.add_relation(Relation.create(who.id, firm.id, RelationType.OFFICER_OF, metadata={"appointed": appointed}))
    graph.add_relation(Relation.create(mail.id, who.id, RelationType.BELONGS_TO))
    return graph


@pytest.fixture
def people(client):
    """Four scans that found someone called Alice Smith or close to it:
    a and b share an email and a company, and disagree on the date of birth and the appointment date;
    c is a namesake with nothing else in common; d has a different name but a's email."""
    _ingest(client, "inv_a", _person("Alice Smith", "alice@example.com", born="1980-01-02"))
    _ingest(client, "inv_b", _person("ALICE  SMITH", "Alice@Example.com", appointed="2004-06-01", born="1981-01-02"))
    _ingest(client, "inv_c", _person("Alice Smith", "a.smith@other.example", company="Other plc"))
    _ingest(client, "inv_d", _person("A. Smith", "alice@example.com", appointed="2004"))
    found = client.get("/api/v2/entities", params={"type": "person", "value": "Alice Smith"}).json()["data"]
    by_scan = {}
    for person in found:
        [scan] = client.get(f"/api/v2/entities/{person['id']}").json()["found_in"]
        by_scan[scan["id"]] = person["id"]
    [d] = client.get("/api/v2/entities", params={"type": "person", "value": "A. Smith"}).json()["data"]
    return {"a": by_scan["inv_a"], "b": by_scan["inv_b"], "c": by_scan["inv_c"], "d": d["id"]}


def _matches(client, entity_id, headers=None):
    r = client.get(f"/api/v2/entities/{entity_id}/matches", headers=headers or {})
    assert r.status_code == 200, r.text
    return {m["id"]: m for m in r.json()["data"]}


def test_suggestions_need_more_than_a_name(client, people):
    found = _matches(client, people["a"])
    assert set(found) == {people["b"], people["d"]}  # c only shares the name
    assert found[people["b"]]["evidence"] == ["The same email address: alice@example.com",
                                              "Both linked to an organisation called Acme Ltd", "The same name"]  # fmt: skip
    assert found[people["d"]]["evidence"] == ["The same email address: alice@example.com",
                                              "Both linked to an organisation called Acme Ltd"]  # fmt: skip
    assert found[people["b"]]["score"] > found[people["d"]]["score"]
    assert _matches(client, people["c"]) == {}
    [email] = client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"}).json()["data"]
    assert _matches(client, email["id"]) == {}  # identifiers are one entity already


def test_a_merge_reads_as_one_and_can_be_undone(client, people):
    a, b = people["a"], people["b"]
    merged = client.post(f"/api/v2/entities/{b}/merge", json={"into": a, "reason": "Same email and company"})
    assert merged.status_code == 201, merged.text
    record = merged.json()
    assert record["entity_id"] == b and record["into_id"] == a and record["moved"] == 1
    assert "The same email address: alice@example.com" in record["evidence"]

    entity = client.get(f"/api/v2/entities/{a}").json()
    assert entity["merged"] == 1 and entity["scans"] == 2
    assert {s["id"]: s["same"] for s in entity["found_in"]} == {"inv_a": "merged", "inv_b": "merged"}
    assert client.get(f"/api/v2/entities/{b}").json()["id"] == a  # the merged one is read as its group
    people_now = client.get("/api/v2/entities", params={"type": "person", "value": "alice smith"}).json()["data"]
    assert len(people_now) == 2  # a (with b) and the namesake c
    assert people["b"] not in _matches(client, a)

    # From scan a's graph, scan b is "the same (merged)"; c is still only the same name.
    seen = client.get("/api/knowledge/sightings", params={"type": "person", "value": "Alice Smith",
                                                          "investigation_id": "inv_a"}).json()  # fmt: skip
    assert {x["investigation_id"]: x["same"] for x in seen["scans"]} == {"inv_b": "merged", "inv_c": "name"}

    # The sources now disagree: on the date of birth and the appointment date (d's "2004" would agree).
    open_items = {r["about"]: r for r in entity["reviews"]}
    assert set(open_items) == {"date of birth", "OFFICER_OF from"}
    assert [v["value"] for v in open_items["date of birth"]["values"]] == ["1980-01-02", "1981-01-02"]
    assert [v["value"] for v in open_items["OFFICER_OF from"]["values"]] == ["2004-05-01", "2004-06-01"]
    assert open_items["OFFICER_OF from"]["other_label"] == "Acme Ltd"

    history = entity["merges"]
    assert history[0]["id"] == record["id"] and history[0]["reason"] == "Same email and company"
    assert any(e["action"] == "knowledge.merge" for e in client.get("/api/audit?limit=20").json())

    undone = client.post(f"/api/v2/merges/{record['id']}/undo")
    assert undone.status_code == 200 and undone.json()["undone_by"]
    assert client.post(f"/api/v2/merges/{record['id']}/undo").status_code == 409
    apart = client.get(f"/api/v2/entities/{a}").json()
    assert apart["merged"] == 0 and apart["scans"] == 1 and apart["reviews"] == []  # what the merge caused goes
    assert client.get(f"/api/v2/entities/{b}").json()["id"] == b
    assert people["b"] in _matches(client, a)  # suggested again
    assert apart["merges"][0]["undone_at"]


def test_reviews_are_resolved_and_stay_decided(client, people):
    client.post(f"/api/v2/entities/{people['b']}/merge", json={"into": people["a"]})
    listed = client.get("/api/v2/reviews").json()["data"]
    assert len(listed) == 2 and {r["status"] for r in listed} == {"open"}
    dob = next(r for r in listed if r["about"] == "date of birth")
    done = client.post(f"/api/v2/reviews/{dob['id']}", json={"status": "resolved", "note": "1980: birth record"})
    assert done.status_code == 200 and done.json()["status"] == "resolved" and done.json()["resolved_by"]
    client.get(f"/api/v2/entities/{people['a']}")  # looking again finds the same item, still resolved
    assert [r["about"] for r in client.get("/api/v2/reviews").json()["data"]] == ["OFFICER_OF from"]
    everything = client.get("/api/v2/reviews", params={"status": "all"}).json()["data"]
    assert {r["status"] for r in everything} == {"open", "resolved"}
    assert client.post(f"/api/v2/reviews/{dob['id']}", json={"status": "maybe"}).status_code == 422


def test_not_the_same_is_remembered(client, people):
    r = client.post(f"/api/v2/entities/{people['a']}/distinct", json={"other": people["d"], "reason": "Different"})
    assert r.status_code == 201
    assert set(_matches(client, people["a"])) == {people["b"]}
    assert people["a"] not in _matches(client, people["d"])


def test_who_may_merge_what(client, people):
    as_jo, as_vic = keys(client)
    a, b = people["a"], people["b"]
    assert client.post(f"/api/v2/entities/{b}/merge", json={"into": a}, headers=as_vic).status_code == 403
    [email] = client.get("/api/v2/entities", params={"type": "email", "value": "alice@example.com"}).json()["data"]
    [firm] = client.get("/api/v2/entities", params={"type": "organization", "value": "Other plc"}).json()["data"]
    assert client.post(f"/api/v2/entities/{email['id']}/merge", json={"into": a}).status_code == 409
    assert client.post(f"/api/v2/entities/{firm['id']}/merge", json={"into": a}).status_code == 409
    assert client.post(f"/api/v2/entities/{a}/merge", json={"into": a}).status_code == 409
    assert client.post(f"/api/v2/entities/{a}/merge", json={"into": "ke_nope"}).status_code == 404

    # Scan b in a restricted case Jo isn't on: not suggested to Jo, and Jo can't merge it.
    secret = new_case(client, title="Source: insider", restricted=True).json()
    _add_scan(client, secret["id"], "inv_b")
    assert people["b"] not in _matches(client, a, as_jo)
    assert client.post(f"/api/v2/entities/{b}/merge", json={"into": a}, headers=as_jo).status_code == 404
    # The owner merges; the disagreements rest on b's claims, so Jo doesn't see them.
    assert client.post(f"/api/v2/entities/{b}/merge", json={"into": a}).status_code == 201
    assert len(client.get("/api/v2/reviews").json()["data"]) == 2
    assert client.get("/api/v2/reviews", headers=as_jo).json()["data"] == []
    assert client.get(f"/api/v2/entities/{a}", headers=as_jo).json()["reviews"] == []
    mine = client.get("/api/v2/reviews").json()["data"][0]
    assert client.post(f"/api/v2/reviews/{mine['id']}", json={"status": "dismissed"}, headers=as_jo).status_code == 404


def test_links_from_two_scans_that_disagree_are_found_when_a_scan_is_added(client):
    _ingest(client, "inv_1", _resolves("2019-03"))
    _ingest(client, "inv_2", _resolves("2020"))
    kg = client.app.state.knowledge
    assert client.portal.call(review.refresh_scan, kg, "ws_default", "inv_2") == 1  # on the domain
    items = client.get("/api/v2/reviews").json()["data"]
    assert {r["about"] for r in items} == {"RESOLVES_TO from"}
    assert {v["value"] for v in items[0]["values"]} == {"2019-03", "2020"}
    _ingest(client, "inv_3", _resolves("2019"))  # less precise: agrees with 2019-03
    assert client.portal.call(review.refresh_scan, kg, "ws_default", "inv_3") == 1  # the same one, no more


def _resolves(since: str) -> IntelligenceGraph:
    g = IntelligenceGraph()
    site = Entity.create(EntityType.DOMAIN, "acme.example", source_module="whois")
    host = Entity.create(EntityType.IP_ADDRESS, "192.0.2.10", source_module="dns")
    for e in (site, host):
        e.first_seen = WHEN
        g.add_entity(e)
    g.add_relation(Relation.create(site.id, host.id, RelationType.RESOLVES_TO, metadata={"since": since}))
    return g


def test_the_backfill_finds_where_scans_already_in_the_graph_disagree(client):
    """Scans added before 1.211.0 have no review items; running the backfill once makes them, and again adds none."""
    from argus.knowledge import backfill

    _ingest(client, "inv_1", _resolves("2019-03"))
    _ingest(client, "inv_2", _resolves("2020"))
    app = client.app
    assert client.get("/api/v2/reviews").json()["data"] == []  # listing doesn't look for them
    first = client.portal.call(lambda: backfill.run(app.state.repo, app.state.knowledge, pause=0))
    assert first["filled"] == 0  # both scans were complete already
    [item] = client.get("/api/v2/reviews").json()["data"]
    assert item["about"] == "RESOLVES_TO from"
    client.portal.call(lambda: backfill.run(app.state.repo, app.state.knowledge, pause=0))
    assert [r["id"] for r in client.get("/api/v2/reviews").json()["data"]] == [item["id"]]
