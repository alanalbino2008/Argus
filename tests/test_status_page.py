"""The public status page and the owner's incidents (1.143.0)."""

from __future__ import annotations

from argus.accounts import status_page
from tests.test_billing import fake_stripe  # noqa: F401
from tests.test_owner_console import anonymous, clock, console, set_up  # noqa: F401


def test_the_status_page_is_public_and_checks_itself(console, clock):  # noqa: F811
    status_page.forget()
    c = anonymous(console)
    snap = c.get("/api/status").json()
    assert snap["status"] == "operational" and snap["summary"] == "All systems working"
    ids = [comp["id"] for comp in snap["components"]]
    assert ids[0] == "app" and "email" in ids and "scans" not in ids  # monitoring is off on this server
    page = c.get("/status")
    assert page.status_code == 200 and "All systems working" in page.text and "Website and API" in page.text
    assert "1.1" not in page.text.split("<main>")[1]  # no version or internals


def test_an_incident_from_post_to_resolved(console, clock):  # noqa: F811
    status_page.forget()
    set_up(console, clock)
    c = console
    bad = c.post("/api/owner/console/incidents", json={"title": "x", "impact": "huge", "message": "m"})
    assert bad.status_code == 422
    made = c.post("/api/owner/console/incidents", json={"title": "Sign-in emails are delayed", "impact": "minor",
                                                       "components": ["email"], "message": "We're looking into it."})  # fmt: skip
    assert made.status_code == 201
    incident = made.json()
    snap = c.get("/api/status").json()
    assert snap["status"] == "degraded" and snap["active"][0]["title"] == "Sign-in emails are delayed"
    assert {x["id"]: x["status"] for x in snap["components"]}["email"] == "degraded"
    assert {x["id"]: x["status"] for x in snap["components"]}["app"] == "operational"
    page = c.get("/status").text
    assert "Sign-in emails are delayed" in page and "We&#x27;re looking into it." in page
    update = {"status": "resolved", "message": "Fixed: the mail provider recovered."}
    assert c.post(f"/api/owner/console/incidents/{incident['id']}", json=update).json()["status"] == "resolved"
    snap = c.get("/api/status").json()
    assert snap["status"] == "operational" and snap["active"] == []
    assert snap["recent"][0]["updates"][-1]["message"] == "Fixed: the mail provider recovered."
    listed = c.get("/api/owner/console/incidents").json()
    assert listed["incidents"][0]["id"] == incident["id"] and "email" in listed["components"]
    assert c.post("/api/owner/console/incidents/inc_nope", json=update).status_code == 404
    actions = [e["action"] for e in c.get("/api/owner/console/activity?limit=50").json()["events"]]
    assert "owner.incident" in actions and "owner.incident_update" in actions


def test_a_major_incident_with_no_component_affects_everything(console, clock):  # noqa: F811
    status_page.forget()
    set_up(console, clock)
    console.post("/api/owner/console/incidents", json={"title": "Outage", "impact": "major", "message": "Down"})
    snap = console.get("/api/status").json()
    assert snap["status"] == "outage" and all(x["status"] == "outage" for x in snap["components"])
    assert snap["summary"] == "Argus is having an outage"


def test_scheduled_maintenance_doesnt_change_status_until_it_starts(console, clock):  # noqa: F811
    status_page.forget()
    set_up(console, clock)
    made = console.post("/api/owner/console/incidents", json={"title": "Database upgrade", "impact": "maintenance",
                                                             "status": "scheduled", "message": "Sunday 02:00 UTC"})  # fmt: skip
    assert console.get("/api/status").json()["status"] == "operational"
    status_page.forget()
    console.post(
        f"/api/owner/console/incidents/{made.json()['id']}", json={"status": "identified", "message": "Started"}
    )
    assert console.get("/api/status").json()["status"] == "maintenance"


def test_only_the_owner_posts_incidents(console):  # noqa: F811
    c = anonymous(console)
    assert c.post(
        "/api/owner/console/incidents", json={"title": "x", "impact": "minor", "message": "m"}
    ).status_code in (401, 403)


def test_no_status_page_on_a_private_server(make_client):
    c = make_client(home_page="false")
    assert c.get("/status").status_code == 404 and c.get("/api/status").status_code == 404
