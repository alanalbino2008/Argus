"""Personal-data requests, records of processing and impact assessments (1.242.0). See :mod:`argus.privacy`."""

from __future__ import annotations

import json

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Investigation, InvestigationStatus, ScanConfig
from argus.privacy.requests import Person, RequestError
from argus.privacy.ropa import _cell
from argus.storage.repository import InvestigationRepository
from tests.test_knowledge_graph import WHEN, _graph

PURPOSE = "Internal fraud investigation, ticket SEC-9"
EMAIL = "Alice@Example.com"


@pytest.fixture
def client(make_client):
    return make_client(knowledge_graph="true", monitors_enabled="false", notifications_enabled="false",
                       report_schedules_enabled="false")  # fmt: skip


@pytest.fixture
def team(client):
    def key(name, role):
        r = client.post("/api/keys", json={"name": name, "role": role})
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['key']}"}

    return {"ada": key("ada", "admin"), "bea": key("bea", "admin"), "cy": key("cy", "analyst")}


def _scan(client, inv: str, graph: IntelligenceGraph, target: str = "acme.example",
          kind: EntityType = EntityType.DOMAIN) -> None:  # fmt: skip
    app = client.app

    async def go() -> None:
        repo = InvestigationRepository(app.state.db)
        await repo.save_investigation(Investigation(
            id=inv, name=inv, workspace_id="ws_default", status=InvestigationStatus.COMPLETED,
            node_count=graph.node_count, edge_count=graph.edge_count,
            config=ScanConfig(target=target, target_type=kind)))  # fmt: skip
        graph.investigation_id = inv
        await repo.save_graph(graph)
        await app.state.knowledge.ingest("ws_default", inv, await app.state.repo.load_graph(inv))

    client.portal.call(go)


def _about_alice() -> IntelligenceGraph:
    graph = IntelligenceGraph()
    mail = Entity.create(EntityType.EMAIL, EMAIL, source_module="hibp")
    mail.first_seen = WHEN
    graph.add_entity(mail)
    return graph


def _case(client, who, **extra):
    r = client.post("/api/cases", json={"title": "Fraud ring", "purpose": PURPOSE, "confirmed": True, **extra},
                    headers=who)  # fmt: skip
    assert r.status_code == 201, r.text
    return r.json()


def _item(client, case_id, who, **body):
    r = client.post(f"/api/cases/{case_id}/items", json=body, headers=who)
    assert r.status_code == 201, r.text
    return r.json()


def _subject(client, case_id, who):
    r = client.post(f"/api/cases/{case_id}/subjects", headers=who, json={
        "name": "Alice Smith", "confirmed": True,
        "known": {"emails": ["alice@example.com"], "phones": ["+44 20 7946 0000"]}})  # fmt: skip
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def world(client, team):
    """Alice is in an open case (a person record, an email entity, a note naming her, an unrelated note), a case on
    legal hold (a note), and a restricted case the administrators aren't on (a person record). One scan is about
    her email; one domain scan found it; another domain scan that found it is in the held case."""
    cy, ada = team["cy"], team["ada"]
    open_case = _case(client, cy)
    held = _case(client, cy, title="Held matter")
    secret = _case(client, cy, title="Source: insider", restricted=True)
    w = {"open": open_case, "held": held, "secret": secret,
         "subject": _subject(client, open_case["id"], cy),
         "secret_subject": _subject(client, secret["id"], cy),
         "entity": _item(client, open_case["id"], cy, kind="entity", data={"type": "email", "value": "ALICE@example.com"}),
         "note": _item(client, open_case["id"], cy, kind="note", title="Call log",
                       body="Rang her on 020 7946 0000; she said to write to alice@example.com"),
         "other": _item(client, open_case["id"], cy, kind="note", title="Unrelated", body="Bob's car is blue"),
         "held_note": _item(client, held["id"], cy, kind="note", title="Held", body="alice@example.com sent the file"),
         }  # fmt: skip
    _scan(client, "inv_about", _about_alice(), target=EMAIL, kind=EntityType.EMAIL)
    _scan(client, "inv_mention", _graph(email=EMAIL))
    _scan(client, "inv_held", _graph(email=EMAIL))
    _item(client, held["id"], cy, kind="scan", data={"investigation_id": "inv_held"})
    assert client.put(f"/api/cases/{held['id']}/legal-hold", json={"hold": True}, headers=ada).status_code == 200
    return w


def _request(client, who, kind="access", **identifiers):
    r = client.post("/api/privacy/requests", headers=who, json={
        "kind": kind, "label": "DSR-2026-014", "identifiers": identifiers or {"emails": [EMAIL]}})  # fmt: skip
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------------------- matching
def test_a_person_is_matched_by_any_spelling_and_names_alone_are_weak():
    alice = Person.of({"emails": [" ALICE@example.COM "], "phones": ["+44 20 7946 0000"], "names": ["Alice  Smith"]})
    assert alice.values == {"names": ["alice smith"], "emails": ["alice@example.com"], "phones": ["+442079460000"]}
    assert alice.mentions("ring 020-7946-0000 or mail Alice@Example.com") == ["alice@example.com", "+442079460000"]
    assert alice.mentions("ALICE SMITH called") == ["alice smith"] and not alice.strong(["alice smith"])
    assert alice.strong(["alice@example.com"])
    handle = Person.of({"usernames": ["al1ce"]})
    assert handle.mentions("@al1ce posted") == ["al1ce"] and handle.mentions("mal1ce posted") == []
    for bad in ({}, {"names": ["Al"]}, {"phones": ["123"]}, {"emails": ["x@y.z"] * 21}):
        with pytest.raises(RequestError):
            Person.of(bad)


def test_csv_cells_cannot_run_as_formulas():
    assert _cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _cell("+1") == "'+1" and _cell("Acme") == "Acme"


# ---------------------------------------------------------------------------- finding and exporting
def test_a_request_finds_everything_and_counts_restricted_cases_without_showing_them(client, team, world):
    ada = team["ada"]
    made = _request(client, ada, emails=[EMAIL], phones=["+442079460000"])
    req, found = made["request"], made["found"]
    assert req["kind"] == "access" and req["status"] == "open" and req["due_at"] > req["received_at"]
    assert not req["overdue"]
    subjects = {s["case_id"]: s for s in found["subjects"]}
    assert subjects[world["open"]["id"]]["name"] == "Alice Smith" and subjects[world["open"]["id"]]["shown"]
    hidden = subjects[world["secret"]["id"]]
    assert not hidden["shown"] and "name" not in hidden and "known" not in hidden
    items = {i["id"]: i for i in found["items"]}
    assert items[world["entity"]["id"]]["about"] and not items[world["note"]["id"]]["about"]
    assert world["held_note"]["id"] in items and world["other"]["id"] not in items
    scans = {s["id"]: s for s in found["scans"]}
    assert scans["inv_about"]["about"] and not scans["inv_mention"]["about"]
    assert scans["inv_held"]["case_ids"] == [world["held"]["id"]]
    cases = found["cases"]
    assert cases[world["secret"]["id"]] == {"id": world["secret"]["id"], "visible": False, "owner": "cy",
                                            "restricted": True, "legal_hold": False, "status": "open",
                                            "matches": 1}  # fmt: skip
    assert found["counts"]["restricted_cases"] == 1 and found["counts"]["held_cases"] == 1
    assert "Source: insider" not in json.dumps(found)

    # the audit log records the request by its id and counts, never the person's details
    events = [e for e in client.get("/api/audit?limit=100", headers=ada).json() if e["action"].startswith("privacy.")]
    assert events and all("alice" not in json.dumps(e).lower() and "7946" not in json.dumps(e) for e in events)
    assert client.get("/api/privacy/requests", headers=ada).json()[0]["id"] == req["id"]
    assert "identifiers" not in client.get("/api/privacy/requests", headers=ada).json()[0]


def test_only_admins_handle_requests_and_bad_ones_are_refused(client, team, world):
    cy, ada = team["cy"], team["ada"]
    body = {"kind": "access", "label": "DSR-1", "identifiers": {"emails": [EMAIL]}}
    assert client.post("/api/privacy/requests", json=body, headers=cy).status_code == 403
    assert client.get("/api/privacy/requests", headers=cy).status_code == 403
    assert client.get("/api/privacy/ropa", headers=cy).status_code == 403
    empty = client.post("/api/privacy/requests", json={**body, "identifiers": {}}, headers=ada)
    assert empty.status_code == 422 and "at least one" in empty.text
    future = client.post("/api/privacy/requests", json={**body, "received_at": "2099-01-01T00:00:00Z"}, headers=ada)
    assert future.status_code == 422
    named = _request(client, ada, names=["Alice Smith"])
    assert named["found"]["names_only"] and not any(s["strong"] for s in named["found"]["subjects"])
    assert client.get("/api/privacy/requests/dsr_nope", headers=ada).status_code == 404


def test_the_export_answers_an_access_request(client, team, world):
    ada = team["ada"]
    req = _request(client, ada, emails=[EMAIL])["request"]
    r = client.get(f"/api/privacy/requests/{req['id']}/export", headers=ada)
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.headers["cache-control"] == "no-store"
    bundle = r.json()
    assert bundle["format"] == "argus-personal-data/1" and bundle["request"]["label"] == "DSR-2026-014"
    assert [s["name"] for s in bundle["subjects"]] == ["Alice Smith"]
    assert {i["id"] for i in bundle["items"]} >= {world["entity"]["id"], world["note"]["id"]}
    assert {s["id"] for s in bundle["scans"]} == {"inv_about", "inv_mention", "inv_held"}
    assert {f["source"] for f in bundle["findings"]} == {"hibp", "companies_house"}  # seen, and linked to a name
    assert bundle["withheld_restricted"] == [{"case_id": world["secret"]["id"], "owner": "cy", "matches": 1}]
    assert "Source: insider" not in r.text
    got = client.get(f"/api/privacy/requests/{req['id']}", headers=ada).json()["request"]
    assert got["outcome"]["exported"]["subjects"] == 1
    assert (
        client.patch(f"/api/privacy/requests/{req['id']}", json={"status": "refused"}, headers=ada).status_code == 422
    )
    assert client.patch(f"/api/privacy/requests/{req['id']}", json={"status": "answered"},
                        headers=ada).json()["closed_by"] == "ada"  # fmt: skip


# ---------------------------------------------------------------------------- erasure
def test_erasure_deletes_what_is_about_them_and_keeps_holds_and_restricted_cases(client, team, world):
    ada, bea, cy = team["ada"], team["bea"], team["cy"]
    access = _request(client, ada)["request"]
    assert client.post(f"/api/privacy/requests/{access['id']}/erase", headers=ada).status_code == 409  # access only
    req = _request(client, ada, kind="erasure", emails=[EMAIL], phones=["+442079460000"])["request"]
    url = f"/api/privacy/requests/{req['id']}"

    plan = client.get(f"{url}/erasure", headers=ada).json()
    assert plan["delete"]["subjects"] == [world["subject"]["id"]]
    assert plan["delete"]["items"] == [world["entity"]["id"]]
    assert plan["delete"]["scans"] == ["inv_about"] and plan["delete"]["mentions"] == ["inv_mention"]
    assert [x["id"] for x in plan["review"]["items"]] == [world["note"]["id"]]  # a note naming her: by hand
    kept_hold = {x["id"] for x in plan["kept"]["legal_hold"]}
    assert kept_hold == {world["held_note"]["id"], "inv_held"}
    assert [x["id"] for x in plan["kept"]["restricted"]] == [world["secret_subject"]["id"]]

    async def remember_platform_matches() -> list[str]:  # 1.247.0: what MISP knew about entities of inv_mention
        from datetime import UTC, datetime

        from argus.storage.db import NotificationChannelRow

        now = datetime.now(UTC)
        async with client.app.state.db.session() as s, s.begin():
            s.add(NotificationChannelRow(id="chn_misp", workspace_id="ws_default", name="MISP", type="misp",
                                         enabled=True, min_severity="high", config={}, created_at=now, updated_at=now))  # fmt: skip
        graph = await client.app.state.repo.load_graph("inv_mention")
        found = [{"entity_id": e.id, "entity_type": e.type.value, "value": e.value, "hits": []}
                 for e in graph.get_all_entities() if e.type.value in ("email", "domain")]  # fmt: skip
        await client.app.state.intel_matches.record(workspace_id="ws_default", investigation_id="inv_mention",
                                                    channel_id="chn_misp", found=found, now=now)  # fmt: skip
        return sorted(f["entity_type"] for f in found)

    assert client.portal.call(remember_platform_matches) == ["domain", "email"]

    client.put("/api/approval-policy", json={"actions": ["privacy.erase"]}, headers=ada)
    pending = client.post(f"{url}/erase", headers=ada)
    assert pending.status_code == 202, pending.text
    approval = pending.json()["approval"]["id"]
    assert client.post(f"/api/approvals/{approval}/approve", json={}, headers=bea).status_code == 200
    done = client.post(f"{url}/erase", headers={**ada, "X-Argus-Approval": approval})
    assert done.status_code == 200, done.text
    erased = done.json()["erased"]
    assert erased["subjects"] == 1 and erased["items"] == 1 and erased["scans"] == 1 and erased["mentions"] == 1

    case = client.get(f"/api/cases/{world['open']['id']}", headers=cy).json()
    ids = {i["id"] for i in case["items"]}
    assert world["entity"]["id"] not in ids and {world["note"]["id"], world["other"]["id"]} <= ids
    assert client.get(f"/api/cases/{world['open']['id']}/subjects", headers=cy).json() == []
    assert len(client.get(f"/api/cases/{world['secret']['id']}/subjects", headers=cy).json()) == 1
    held = client.get(f"/api/cases/{world['held']['id']}", headers=cy).json()
    assert world["held_note"]["id"] in {i["id"] for i in held["items"]}
    assert client.get("/api/investigations/inv_about", headers=ada).status_code == 404

    app = client.app

    async def check() -> tuple[list[str], list[str], list[dict]]:
        mention = await app.state.repo.load_graph("inv_mention")
        kept = await app.state.repo.load_graph("inv_held")
        found = await app.state.knowledge.find("ws_default", "email", EMAIL)
        types = lambda g: sorted(e.type.value for e in g.get_all_entities())  # noqa: E731
        return types(mention), types(kept), found

    mention, kept, found = client.portal.call(check)
    assert "email" not in mention and "domain" in mention  # cut out of the other scan, the rest stays

    async def platform_matches() -> list[str]:
        return [m["entity_type"] for m in await app.state.intel_matches.list(workspace_id="ws_default",
                                                                             investigation_id="inv_mention")]  # fmt: skip

    assert client.portal.call(platform_matches) == ["domain"]  # what MISP said about her email goes with it
    assert "email" in kept  # the held case's scan is untouched
    assert len(found) == 1 and {c["investigation_id"] for c in found[0]["claims"]} == {"inv_held"}

    after = client.get(url, headers=ada).json()
    assert after["request"]["status"] == "erased" and after["found"] is None
    assert after["request"]["identifiers"] == {"redacted": True, "counts": {"emails": 1, "phones": 1}}
    assert after["request"]["outcome"]["kept"] == {"legal_hold": 2, "restricted": 1}
    assert client.post(f"{url}/erase", headers=ada).status_code == 409
    assert client.get(f"{url}/export", headers=ada).status_code == 409
    assert client.patch(url, json={"status": "open"}, headers=ada).status_code == 409
    events = client.get("/api/audit?limit=200", headers=ada).json()
    assert any(e["action"] == "privacy.erase" and e["details"]["erased"]["subjects"] == 1 for e in events)


def test_a_request_record_is_deleted_only_once_dealt_with(client, team, world):
    ada = team["ada"]
    req = _request(client, ada)["request"]
    url = f"/api/privacy/requests/{req['id']}"
    assert client.delete(url, headers=ada).status_code == 409
    client.patch(url, json={"status": "closed", "note": "Withdrawn by the requester"}, headers=ada)
    assert client.delete(url, headers=ada).status_code == 204
    assert client.get(url, headers=ada).status_code == 404


# ---------------------------------------------------------------------------- records of processing and DPIA
def test_records_of_processing_hold_counts_not_people(client, team, world):
    ada = team["ada"]
    client.patch(f"/api/cases/{world['open']['id']}", json={"lawful_basis": "legal_claims"}, headers=team["cy"])
    record = client.get("/api/privacy/ropa", headers=ada).json()
    assert record["format"] == "argus-ropa/1"
    bases = {a["lawful_basis"]: a for a in record["activities"]}
    assert bases["legal_claims"]["cases"] == 1 and bases["legal_claims"]["people"] == 1
    assert bases["none"]["cases"] == 2 and bases["none"]["restricted"] == 1 and bases["none"]["legal_hold"] == 1
    assert record["data_subjects"]["people_researched"] == 2
    assert {c["category"] for c in record["categories"]} >= {"Email addresses", "Phone numbers", "Names"}
    assert "hibp" in {s["source"] for s in record["sources"]}
    assert record["security"]["case_data_encrypted"] is False  # no case vault in this installation: said plainly
    text = json.dumps(record).lower()
    assert "alice" not in text and "source: insider" not in text and "fraud ring" not in text
    csv = client.get("/api/privacy/ropa?format=csv", headers=ada)
    assert csv.status_code == 200 and csv.text.startswith("section,item,value")
    assert client.get("/api/privacy/ropa?format=xml", headers=ada).status_code == 422


def test_a_case_gets_a_draft_impact_assessment(client, team, world):
    cy, ada = team["cy"], team["ada"]
    a = client.get(f"/api/cases/{world['open']['id']}/dpia", headers=cy).json()
    assert a["format"] == "argus-dpia/1" and len(a["criteria"]) == 9
    answers = {c["key"]: c["answer"] for c in a["criteria"]}
    assert answers["automated_decision"] == "no" and answers["vulnerable"] == "unknown"
    assert a["scale"]["people"] == 1 and a["verdict"] in ("likely", "check", "unlikely")
    md = client.get(f"/api/cases/{world['open']['id']}/dpia?format=md", headers=cy)
    assert md.status_code == 200 and md.text.startswith("# Data protection impact assessment: Fraud ring")
    assert "| Systematic monitoring |" in md.text
    assert client.get(f"/api/cases/{world['secret']['id']}/dpia", headers=ada).status_code == 404  # need-to-know
