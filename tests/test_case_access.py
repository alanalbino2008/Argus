"""Need-to-know access (1.241.0): a lawful basis on cases, break-glass into restricted cases, legal hold inside a
case. See :mod:`argus.security.case_access`."""

from __future__ import annotations

import re

import pytest

PURPOSE = "Internal fraud investigation, ticket SEC-9"


@pytest.fixture
def client(make_client):
    return make_client(monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false")


@pytest.fixture
def team(client):
    def key(name, role):
        r = client.post("/api/keys", json={"name": name, "role": role})
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['key']}"}

    return {"ada": key("ada", "admin"), "bea": key("bea", "admin"), "cy": key("cy", "analyst"),
            "dee": key("dee", "analyst")}  # fmt: skip


def _case(c, who=None, **extra):
    r = c.post("/api/cases", json={"title": "Fraud ring", "purpose": PURPOSE, "confirmed": True, **extra},
               headers=who or {})  # fmt: skip
    assert r.status_code == 201, r.text
    return r.json()


def _person(c, case_id, who=None):
    return c.post(f"/api/cases/{case_id}/subjects", json={"name": "Jane Roe", "confirmed": True}, headers=who or {})


# ---------------------------------------------------------------------------- lawful basis
def test_a_case_records_its_lawful_basis(client):
    case = _case(client, lawful_basis="legal_claims")
    assert case["lawful_basis"] == "legal_claims" and case["access"] == "owner"
    assert client.get(f"/api/cases/{case['id']}").json()["lawful_basis"] == "legal_claims"
    bad = client.post("/api/cases", json={"title": "x", "purpose": PURPOSE, "confirmed": True, "lawful_basis": "vibes"})
    assert bad.status_code == 422 and "must be one of" in bad.text
    other = client.post(
        "/api/cases", json={"title": "x", "purpose": PURPOSE, "confirmed": True, "lawful_basis": "other"}
    )
    assert other.status_code == 422 and "authorisation" in other.text
    assert _case(client, lawful_basis="other", authorization="Board resolution 2026-04")["lawful_basis"] == "other"
    assert (
        client.patch(f"/api/cases/{case['id']}", json={"lawful_basis": "consent"}).json()["lawful_basis"] == "consent"
    )
    assert client.patch(f"/api/cases/{case['id']}", json={"lawful_basis": "nope"}).status_code == 422
    events = client.get("/api/audit?limit=50").json()
    assert any(e["action"] == "case.create" and e["details"].get("lawful_basis") == "legal_claims" for e in events)


def test_the_policy_starts_off_for_existing_workspaces_and_on_for_new_ones(client, team):
    policy = client.get("/api/case-access/policy").json()
    assert policy["require_basis"] == "off" and policy["break_glass"] is False and policy["break_glass_hours"] == 4
    assert {b["code"] for b in policy["lawful_bases"]} >= {"consent", "journalism", "law_enforcement", "other"}
    case = _case(client)
    assert _person(client, case["id"]).status_code == 201  # nothing changes for a workspace made before 1.241.0

    assert client.post("/api/workspaces", json={"name": "Red Team"}).status_code == 201
    red = {"X-Argus-Workspace": "red-team"}
    assert client.get("/api/case-access/policy", headers=red).json()["require_basis"] == "people"
    fresh = _case(client, red)
    refused = _person(client, fresh["id"], red)
    assert refused.status_code == 422 and "lawful basis" in refused.json()["detail"]
    client.patch(f"/api/cases/{fresh['id']}", json={"lawful_basis": "contract"}, headers=red)
    assert _person(client, fresh["id"], red).status_code == 201
    # with a person in it, the case keeps its basis
    cleared = client.patch(f"/api/cases/{fresh['id']}", json={"lawful_basis": ""}, headers=red)
    assert cleared.status_code == 422


def test_only_admins_set_the_policy_and_all_means_every_case(client, team):
    assert client.put("/api/case-access/policy", json={"require_basis": "all"}, headers=team["cy"]).status_code == 403
    assert client.put("/api/case-access/policy", json={"require_basis": "sometimes"}).status_code == 422
    assert client.put("/api/case-access/policy", json={"break_glass_hours": 48}).status_code == 422
    policy = client.put("/api/case-access/policy", json={"require_basis": "all"}, headers=team["ada"]).json()
    assert policy["require_basis"] == "all" and policy["updated_by"] == "ada"
    refused = client.post("/api/cases", json={"title": "x", "purpose": PURPOSE, "confirmed": True})
    assert refused.status_code == 422 and "every case" in refused.json()["detail"]
    case = _case(client, lawful_basis="public_task")
    assert client.patch(f"/api/cases/{case['id']}", json={"lawful_basis": ""}).status_code == 422
    assert client.patch(f"/api/cases/{case['id']}", json={"title": "Renamed"}).status_code == 200
    quick = client.post("/api/investigate", json={"identifier": "jane.roe@example.org", "purpose": PURPOSE,
                                                  "confirmed": True})  # fmt: skip
    assert quick.status_code == 422 and "lawful basis" in quick.text
    events = client.get("/api/audit?limit=50").json()
    assert any(e["action"] == "case_policy.update" and e["details"]["changed"] == {"require_basis": ["off", "all"]}
               for e in events)  # fmt: skip


# ---------------------------------------------------------------------------- break-glass
def _restricted(client, team):
    case = _case(client, team["cy"], restricted=True, members=["dee"])
    client.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Source", "body": "Met at the cafe"},
                headers=team["cy"])  # fmt: skip
    return case


def test_break_glass_is_off_until_an_admin_allows_it(client, team):
    case = _restricted(client, team)
    assert client.get(f"/api/cases/{case['id']}", headers=team["ada"]).status_code == 404  # no admin exception
    reason = {"reason": "Owner unreachable; regulator demand REF-77 due today"}
    assert client.post(f"/api/cases/{case['id']}/break-glass", json=reason, headers=team["ada"]).status_code == 403
    assert client.get("/api/case-access/restricted", headers=team["ada"]).status_code == 403
    allowed = client.put("/api/case-access/policy", json={"break_glass": True}, headers=team["ada"])
    assert allowed.json()["break_glass"] is True
    alerts = client.get("/api/alerts", headers=team["ada"]).json()
    assert any((a.get("summary") or {}).get("break_glass_allowed") for a in alerts)


def test_break_glass_is_read_only_alerted_told_and_ended_by_the_owner(client, team):
    ada, cy, dee = team["ada"], team["cy"], team["dee"]
    case = _restricted(client, team)
    client.put("/api/case-access/policy", json={"break_glass": True, "break_glass_hours": 2}, headers=ada)

    listed = client.get("/api/case-access/restricted", headers=ada).json()
    (row,) = [r for r in listed if r["id"] == case["id"]]
    assert row["owner"] == "cy" and row["members"] == 1 and row["break_glass"] is None
    assert "title" not in row and "purpose" not in row  # only that it exists, never what it is about
    assert client.get("/api/case-access/restricted", headers=cy).status_code == 403  # admins only

    url = f"/api/cases/{case['id']}/break-glass"
    assert client.post(url, json={"reason": "need it"}, headers=ada).status_code == 422
    assert client.post(url, json={"reason": "Owner unreachable for the regulator"}, headers=cy).status_code == 403
    grant = client.post(url, json={"reason": "Owner unreachable; regulator demand REF-77", "hours": 8}, headers=ada)
    assert grant.status_code == 201, grant.text
    grant = grant.json()
    assert grant["who"] == "ada" and grant["active"] and grant["reason"].startswith("Owner unreachable")
    seen = client.get(f"/api/cases/{case['id']}", headers=ada).json()
    assert seen["access"] == "break_glass" and seen["break_glass"]["id"] == grant["id"]
    assert [i["title"] for i in seen["items"]] == ["Source"]
    assert any(c["id"] == case["id"] and c["access"] == "break_glass"
               for c in client.get("/api/cases", headers=ada).json())  # fmt: skip
    (v2,) = [c for c in client.get("/api/v2/cases", headers=ada).json()["data"] if c["id"] == case["id"]]
    assert v2["access"] == "break_glass" and v2["break_glass"]["id"] == grant["id"] and v2["counts"]["note"] == 1

    # read only: no edits, no additions, no deletions
    assert client.patch(f"/api/cases/{case['id']}", json={"title": "Mine now"}, headers=ada).status_code == 403
    item = client.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "x"}, headers=ada)
    assert item.status_code == 403 and "read only" in item.json()["detail"]
    assert _person(client, case["id"], ada).status_code == 403
    assert client.delete(f"/api/cases/{case['id']}", headers=ada).status_code == 403  # nor the case itself
    body = {"target": "example.com", "authorized": True, "purpose": "Regulator demand REF-77", "case_id": case["id"]}
    scan = client.post("/api/scan", json=body, headers=ada)
    assert scan.status_code == 403 and "read only" in scan.json()["detail"]  # no searches in the case either
    # a hold can be put on (it only preserves) but never taken off through break-glass
    hold = f"/api/cases/{case['id']}/legal-hold"
    assert client.put(hold, json={"hold": True, "note": "Regulator demand"}, headers=ada).status_code == 200
    assert client.put(hold, json={"hold": False}, headers=ada).status_code == 403

    # never silent: audited, a high alert without the title, and the owner and member are told
    events = client.get("/api/audit?limit=100", headers=ada).json()
    opened = [e for e in events if e["action"] == "case.break_glass"]
    assert opened and opened[0]["details"]["hours"] == 2  # capped at the workspace's maximum
    assert any(e["action"] == "case.view" and (e["details"] or {}).get("break_glass") == grant["id"] for e in events)
    (alert,) = [a for a in client.get("/api/alerts", headers=ada).json() if (a.get("summary") or {}).get("break_glass")]
    assert alert["severity"] == "high" and "Fraud ring" not in alert["headline"]
    for person in (cy, dee):
        inbox = client.get("/api/inbox", headers=person).json()
        notes = inbox["notifications"] if isinstance(inbox, dict) else inbox
        assert any(n["kind"] == "break_glass" and n["actor"] == "ada" for n in notes)
    history = client.get(url, headers=cy).json()
    assert [h["id"] for h in history] == [grant["id"]]

    # the owner ends it early; the case is hidden from the admin again
    assert client.delete(f"{url}/{grant['id']}", headers=team["bea"]).status_code == 404
    assert client.delete(f"{url}/{grant['id']}", headers=cy).status_code == 204
    assert client.get(f"/api/cases/{case['id']}", headers=ada).status_code == 404
    assert case["id"] not in {c["id"] for c in client.get("/api/v2/cases", headers=ada).json()["data"]}
    assert client.get(url, headers=cy).json()[0]["ended_by"] == "cy"
    assert client.delete(f"{url}/{grant['id']}", headers=cy).status_code == 404


def test_grants_end_when_no_longer_needed_and_visible_cases_need_none(client, team):
    ada, cy = team["ada"], team["cy"]
    client.put("/api/case-access/policy", json={"break_glass": True}, headers=ada)
    open_case = _case(client, cy)
    assert client.post(f"/api/cases/{open_case['id']}/break-glass", json={"reason": "Checking an open case by mistake"},
                       headers=ada).status_code == 409  # fmt: skip
    case = _restricted(client, team)
    url = f"/api/cases/{case['id']}/break-glass"
    first = client.post(url, json={"reason": "Owner unreachable; regulator demand REF-77"}, headers=ada).json()
    second = client.post(url, json={"reason": "Second look for the same regulator demand"}, headers=ada).json()
    assert [g["active"] for g in client.get(url, headers=cy).json()] == [True, False]  # a new one replaces the old
    assert second["id"] != first["id"]
    # the holder can end their own grant
    assert client.delete(f"{url}/{second['id']}", headers=ada).status_code == 204
    third = client.post(url, json={"reason": "Third look for the same regulator demand"}, headers=ada).json()
    client.patch(f"/api/cases/{case['id']}", json={"members": ["dee", "ada"]}, headers=cy)
    assert client.get(url, headers=cy).json()[0]["id"] == third["id"]
    assert not client.get(url, headers=cy).json()[0]["active"]  # joined as a member: the grant has ended
    assert client.get(f"/api/cases/{case['id']}", headers=ada).json()["access"] == "member"


def test_break_glass_can_need_a_second_admin(client, team):
    ada, bea = team["ada"], team["bea"]
    client.put("/api/case-access/policy", json={"break_glass": True}, headers=ada)
    client.put("/api/approval-policy", json={"actions": ["case.break_glass"]}, headers=ada)
    case = _restricted(client, team)
    url = f"/api/cases/{case['id']}/break-glass"
    body = {"reason": "Owner unreachable; regulator demand REF-77"}
    pending = client.post(url, json=body, headers=ada)
    assert pending.status_code == 202, pending.text
    approval = pending.json()["approval"]["id"]
    assert client.post(f"/api/approvals/{approval}/approve", json={}, headers=bea).status_code == 200
    done = client.post(url, json=body, headers={**ada, "X-Argus-Approval": approval})
    assert done.status_code == 201 and done.json()["who"] == "ada"


def test_a_grant_does_not_reach_cross_case_lookups(client, team):
    """Break-glass opens the case, not the knowledge graph's or the Index's view across cases."""
    from pathlib import Path

    from argus.collect import index
    from argus.knowledge import access

    assert "break_glass" not in Path(access.__file__).read_text()
    assert "glass" not in Path(index.__file__).read_text()


# ---------------------------------------------------------------------------- legal hold
def test_legal_hold_stops_every_deletion_inside_the_case(client):
    case = _case(client)
    note = client.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Kept"}).json()
    assert (
        client.put(f"/api/cases/{case['id']}/legal-hold", json={"hold": True, "note": "Matter 2026-114"}).status_code
        == 200
    )
    refused = client.delete(f"/api/cases/{case['id']}/items/{note['id']}")
    assert refused.status_code == 409 and "legal hold" in refused.json()["detail"]
    from argus.api import server

    routes = [p for p, ops in server.app.openapi()["paths"].items()
              if "delete" in ops and p.startswith("/api/cases/{case_id}/")]  # fmt: skip
    assert len(routes) >= 10
    for route in routes:
        path = re.sub(r"\{(?!case_id)[^}]+\}", "x", route).replace("{case_id}", case["id"])
        status = client.delete(path).status_code
        if route.startswith(("/api/cases/{case_id}/live", "/api/cases/{case_id}/break-glass")):
            assert status != 409, route  # leaving the live view or ending a grant destroys nothing kept
        else:
            assert status == 409, (route, status)
    client.put(f"/api/cases/{case['id']}/legal-hold", json={"hold": False})
    assert client.delete(f"/api/cases/{case['id']}/items/{note['id']}").status_code == 204
