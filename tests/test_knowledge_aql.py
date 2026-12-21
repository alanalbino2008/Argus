"""AQL over the knowledge graph (1.212.0): across every scan, as of a time, from sources of a grade."""

from __future__ import annotations

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Relation, RelationType
from argus.intel.query import QueryError
from argus.knowledge import aql
from tests.test_cases import keys, new_case
from tests.test_knowledge_access import _add_scan, _ingest
from tests.test_knowledge_graph import WHEN


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", monitors_enabled="false", notifications_enabled="false",
                       report_schedules_enabled="false")  # fmt: skip


def _officer(name: str, email: str, *, appointed: str, resigned: str | None = None,
             also: str | None = None) -> IntelligenceGraph:  # fmt: skip
    graph = IntelligenceGraph()
    mail = Entity.create(EntityType.EMAIL, email, source_module="hibp")
    who = Entity.create(EntityType.PERSON, name, source_module="companies_house")
    firm = Entity.create(EntityType.ORGANIZATION, "Acme Ltd", source_module="companies_house")
    extra = [Entity.create(EntityType.EMAIL, also, source_module="hibp")] if also else []
    for e in (mail, who, firm, *extra):
        e.first_seen = WHEN
        graph.add_entity(e)
    dates = {"appointed": appointed, **({"resigned": resigned} if resigned else {})}
    graph.add_relation(Relation.create(who.id, firm.id, RelationType.OFFICER_OF, metadata=dates))
    graph.add_relation(Relation.create(mail.id, who.id, RelationType.BELONGS_TO))
    return graph


@pytest.fixture
def scans(client):
    """Alice was an officer of Acme from 2004 to March 2012; Bob from 2015. Both scans found Alice's email."""
    _ingest(client, "inv_a", _officer("Alice Smith", "alice@example.com", appointed="2004-05-01", resigned="2012-03"))
    _ingest(client, "inv_b", _officer("Bob Jones", "bob@example.com", appointed="2015", also="Alice@Example.com"))


def ask(client, text: str, headers: dict | None = None, status: int = 200) -> dict:
    r = client.post("/api/v2/query", json={"query": text}, headers=headers or {})
    assert r.status_code == status, r.text
    return r.json()


def labels(result: dict) -> list[str]:
    return sorted(row["label"] for row in result["data"])


def test_across_scans_with_what_each_was_found_by(client, scans):
    found = ask(client, "type:email")
    assert labels(found) == ["alice@example.com", "bob@example.com"] and found["complete"]
    by = {row["label"]: row for row in found["data"]}
    assert by["alice@example.com"]["scans"] == 2 and by["bob@example.com"]["scans"] == 1
    assert by["alice@example.com"]["sources"] == ["hibp"] and by["alice@example.com"]["grade"] == "D"
    assert labels(ask(client, "type:email scans>=2")) == ["alice@example.com"]
    assert ask(client, "* | group type")["groups"][0] == {"key": "email", "count": 2}
    assert any(a["action"] == "knowledge.query" for a in client.get("/api/audit?limit=10").json())


def test_at_and_during(client, scans):
    officers = "type:person -[OFFICER_OF]-> type:organization"
    who = "type:organization <-[OFFICER_OF]- type:person"
    assert labels(ask(client, f"{who} AT 2010")) == ["Alice Smith"]
    assert labels(ask(client, f"{who} AT 2012-03")) == ["Alice Smith"]  # resigned during March: still then
    assert labels(ask(client, f"{who} AT 2012-04")) == []
    assert labels(ask(client, f"{who} AT 2016-07-01")) == ["Bob Jones"]
    assert labels(ask(client, f"{who} DURING 2011..2016")) == ["Alice Smith", "Bob Jones"]
    assert labels(ask(client, f"{who} DURING ..2005")) == ["Alice Smith"]
    result = ask(client, f"{officers} AT 2010 | limit 5")
    assert result["scope"] == ["AT 2010"] and len(result["links"]) == 1
    link = result["links"][0]
    assert (link["type"], link["valid_from"], link["valid_to"]) == ("OFFICER_OF", "2004-05-01", "2012-03")
    # Without dates from its source, a claim holds when it was found.
    assert labels(ask(client, "type:email AT 2026")) == ["alice@example.com", "bob@example.com"]
    assert labels(ask(client, "type:email AT 2020")) == []


def test_grade(client, scans):
    assert labels(ask(client, "type:person GRADE A-B")) == ["Alice Smith", "Bob Jones"]  # Companies House: B
    assert labels(ask(client, "type:person GRADE D")) == []
    assert labels(ask(client, "type:email GRADE d")) == ["alice@example.com", "bob@example.com"]  # HIBP: D


def test_paths(client, scans):
    result = ask(client, "path from type:email to type:organization max 3")
    assert result["kind"] == "paths" and result["paths"]
    route = result["paths"][0]
    assert [n["type"] for n in route["nodes"]] == ["email", "person", "organization"] and route["hops"] == 2
    assert [link["type"] for link in route["links"]] == ["BELONGS_TO", "OFFICER_OF"]
    assert ask(client, "path from type:email to type:organization max 1")["paths"] == []


def test_need_to_know(client, scans):
    secret = new_case(client, title="Source: insider", restricted=True).json()
    _add_scan(client, secret["id"], "inv_b")
    jo, _vic = keys(client)
    found = ask(client, "type:email", headers=jo)
    assert labels(found) == ["alice@example.com"] and found["data"][0]["scans"] == 1
    assert labels(ask(client, "type:person", headers=jo)) == ["Alice Smith"]
    assert ask(client, "path from type:email to type:person max 2", headers=jo)["paths"][0]["nodes"][1]["label"] == \
        "Alice Smith"  # fmt: skip
    assert labels(ask(client, "type:email")) == ["alice@example.com", "bob@example.com"]  # the owner is on it


def test_merged_entities_are_one(client, scans):
    people = {p["label"]: p["id"] for p in ask(client, "type:person")["data"]}
    r = client.post(f"/api/v2/entities/{people['Bob Jones']}/merge", json={"into": people["Alice Smith"]})
    assert r.status_code == 201, r.text
    [person] = ask(client, "type:person")["data"]
    assert person["id"] == people["Alice Smith"] and person["scans"] == 2
    who = "type:organization <-[OFFICER_OF]- type:person"
    assert labels(ask(client, f"{who} AT 2016")) == ["Alice Smith"]  # Bob's appointment, read as hers


def test_mistakes_are_explained(client, scans):
    for text, message in (("type:email AT 2019-13", "year, year-month or date"),
                          ("type:email DURING 2020..2019", "ends before it starts"),
                          ("type:email GRADE G", "GRADE takes"), ("* | sort pagerank", "one investigation"),
                          ("tag:vip", "one investigation"), ("type:nothing", "unknown entity type")):  # fmt: skip
        body = ask(client, text, status=400)
        assert message in body["detail"], body
    assert "at character 14" in ask(client, "type:email AT 2019-13", status=400)["detail"]


def test_a_query_that_reaches_a_limit_says_so(client, scans, monkeypatch):
    assert ask(client, "type:email")["complete"]
    monkeypatch.setattr(aql, "MAX_SEEDS", 1)  # followed outwards from: capped
    result = ask(client, "type:email -> *")
    assert not result["complete"] and result["incomplete_because"] == ["the first step matched more than 1 entities"]
    assert ask(client, "type:email")["complete"]  # a plain filter's matches are its answer
    monkeypatch.setattr(aql, "MAX_SCANNED", 1)
    monkeypatch.setattr(aql, "SCAN_BATCH", 1)
    result = ask(client, "type:email")
    assert result["count"] == 1 and result["incomplete_because"] == ["it reached the most it reads at once"]


def test_off_when_the_graph_is_off(make_client):
    off = make_client(
        monitors_enabled="false",
        notifications_enabled="false",
        report_schedules_enabled="false",
        knowledge_graph="false",
    )
    assert off.post("/api/v2/query", json={"query": "*"}).status_code == 404
    assert off.get("/api/v2/query").status_code == 404


def test_help(client):
    body = client.get("/api/v2/query").json()
    assert any("DURING" in row["form"] for row in body["syntax"]) and body["examples"]


def test_seed_types():
    assert aql.seed_types("type:email -> *") == {"email"}
    assert aql.seed_types("email OR phone") == {"email", "phone"}
    assert aql.seed_types("type:email OR label:x") is None
    assert aql.seed_types("NOT type:email") is None
    assert aql.seed_types("path from type:person to type:email") == {"person"}


def test_one_investigation_points_to_across_all_scans():
    from argus.intel.query import run_query

    with pytest.raises(QueryError, match="works across all scans") as caught:
        run_query(IntelligenceGraph(), "date AT 2019")
    assert caught.value.position == 5
    assert run_query(IntelligenceGraph(), "type:email at")["count"] == 0  # "at" as text reads as before
