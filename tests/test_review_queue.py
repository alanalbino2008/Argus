"""Review (1.240.0): what is waiting for each person, in one list: approvals, alerts and AI-planned steps."""

from __future__ import annotations

import pytest

from tests.test_collaboration import _case, _user


@pytest.fixture
def client(make_client):
    return make_client(monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false")


@pytest.fixture
def people(client):
    return {
        "ada": _user(client, "ada@example.org", "admin", name="Ada Min"),
        "bob": _user(client, "bob@example.org", "admin", name="Bob Admin"),
        "ana": _user(client, "ana@example.org", name="Ana Lyst"),
        "out": _user(client, "out@example.org", name="Out Sider"),
        "vic": _user(client, "vic@example.org", "viewer", name="Vic Ewer"),
    }


def _review(client, who) -> dict:
    res = client.get("/api/review", headers=who["h"])
    assert res.status_code == 200, res.text
    return res.json()


def _alert(client, severity: str, headline: str) -> dict:
    return client.portal.call(lambda: client.app.state.monitors.create_alert(
        monitor_id=None, investigation_id="", previous_investigation_id="", target="acme.example", severity=severity,
        headline=headline, summary={"brand_watch": {"findings": [{"display": "acme-login.example"}]}},
        workspace_id="ws_default", notify=False))  # fmt: skip


def test_approvals_wait_for_another_administrator(client, people):
    ada, bob, ana = people["ada"], people["bob"], people["ana"]
    assert client.put("/api/approval-policy", json={"actions": ["case.delete"]}, headers=ada["h"]).status_code == 200
    case = _case(client, bob)
    asked = client.delete(f"/api/cases/{case['id']}", headers=bob["h"])
    assert asked.status_code == 202, asked.text

    assert _review(client, ada)["counts"]["alerts"] == 0  # the "approval needed" alert is the request below
    mine = _review(client, bob)
    assert mine["approvals"] == [] and [a["action"] for a in mine["waiting"]] == ["case.delete"]  # not his to decide
    theirs = _review(client, ada)
    assert theirs["can"]["decide"] and [a["action"] for a in theirs["approvals"]] == ["case.delete"]
    assert theirs["counts"]["approvals"] == 1 and theirs["waiting"] == []
    analyst = _review(client, ana)
    assert not analyst["can"]["decide"] and analyst["approvals"] == []  # only an administrator decides

    # Decided from the review, the request leaves both lists; the requester can then go ahead.
    approval = theirs["approvals"][0]
    assert (
        client.post(f"/api/approvals/{approval['id']}/approve", json={"note": "ok"}, headers=ada["h"]).status_code
        == 200
    )
    assert _review(client, ada)["approvals"] == [] and _review(client, bob)["waiting"] == []


def test_alerts_are_yours_or_nobodys_most_severe_first(client, people):
    ana = people["ana"]
    low = _alert(client, "low", "A quiet change")
    critical = _alert(client, "critical", "Lookalike domain live")
    taken = _alert(client, "high", "Someone else has this")
    client.portal.call(lambda: client.app.state.monitors.update_alert(taken["id"], workspace_id="ws_default", by="x",
                                                                      assignee="out@example.org"))  # fmt: skip

    review = _review(client, ana)
    assert [a["id"] for a in review["alerts"]] == [critical["id"], low["id"]]
    card = review["alerts"][0]
    assert card["detail"] == "acme-login.example" and "summary" not in card  # one line, not the raw summary

    # Take it: still in the list (now yours); resolve it: gone.
    url = f"/api/alerts/{critical['id']}"
    assert client.patch(url, json={"assignee": "me", "status": "investigating"}, headers=ana["h"]).status_code == 200
    assert critical["id"] in [a["id"] for a in _review(client, ana)["alerts"]]
    assert critical["id"] not in [a["id"] for a in _review(client, people["out"])["alerts"]]  # it's Ana's now
    assert client.patch(url, json={"status": "resolved"}, headers=ana["h"]).status_code == 200
    assert [a["id"] for a in _review(client, ana)["alerts"]] == [low["id"]]

    viewer = _review(client, people["vic"])
    assert not viewer["can"]["triage"] and [a["id"] for a in viewer["alerts"]] == [low["id"]]  # sees, can't act


def test_planned_steps_wait_in_open_cases_you_can_open(client, people):
    ana, out = people["ana"], people["out"]
    case = _case(client, ana, restricted=True)
    steps = [
        {"n": 0, "tool": "domain", "name": "Domain footprint", "target": "acme.example", "status": "proposed",
         "why": "The charity's site", "people_data": False, "paid": [], "needs_approval": False},
        {"n": 1, "tool": "person", "name": "Person search", "target": "Jane Roe", "status": "proposed",
         "people_data": True, "paid": ["People Data Labs"], "needs_approval": True},
        {"n": 2, "tool": "domain", "name": "Domain footprint", "target": "other.example", "status": "dismissed"},
        {"n": 3, "tool": "domain", "name": "Domain footprint", "target": "nowhere.example", "status": "blocked"},
    ]  # fmt: skip
    plan = client.portal.call(lambda: client.app.state.case_plans.create(
        workspace_id="ws_default", case_id=case["id"], goal="Who runs it?", by=ana["email"], data={"steps": steps}))  # fmt: skip

    review = _review(client, ana)
    assert [(s["n"], s["target"]) for s in review["steps"]] == [(0, "acme.example"), (1, "Jane Roe")]
    person = review["steps"][1]
    assert person["people_data"] and person["needs_approval"] and person["paid"] == ["People Data Labs"]
    assert person["case_title"] == case["title"] and person["case_purpose"] == case["purpose"]
    assert person["plan_id"] == plan["id"]
    assert _review(client, out)["steps"] == []  # a restricted case they can't open
    assert _review(client, people["vic"])["steps"] == []  # a viewer runs nothing

    # Leave one out from the review: it goes; a closed case's steps wait for it to reopen.
    dismissed = client.post(f"/api/cases/{case['id']}/plans/{plan['id']}/steps/0/dismiss", headers=ana["h"])
    assert dismissed.status_code == 200, dismissed.text
    assert [s["n"] for s in _review(client, ana)["steps"]] == [1]
    assert client.patch(f"/api/cases/{case['id']}", json={"status": "closed"}, headers=ana["h"]).status_code == 200
    review = _review(client, ana)
    assert review["steps"] == [] and review["counts"]["total"] == 0


def test_nothing_waiting_and_counts(client, people):
    review = _review(client, people["ana"])
    assert review["counts"] == {"approvals": 0, "waiting": 0, "alerts": 0, "steps": 0, "total": 0}
    assert review["you"] == "ana@example.org"
