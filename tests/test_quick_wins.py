"""1.129.0: the demo can be removed, deleted scans leave no rating behind, the infrastructure scanner refuses
profile links, people and links are never rated, and the top bar names the person signed in."""

from __future__ import annotations

import pytest

from argus.intel.rating import rateable

SCAN = {"authorized": True, "max_depth": 1, "purpose": "Authorised assessment of our own estate"}


def test_the_demo_can_be_removed_without_touching_real_data(client):
    assert client.get("/api/demo").json()["loaded"] is False
    demo_id = client.post("/api/demo").json()["investigation_id"]
    status = client.get("/api/demo").json()
    assert status == {"loaded": True, "target": "acme-corp.example"}
    assert any(r["target"] == "acme-corp.example" for r in client.get("/api/ratings").json()["organisations"])
    assert any(w["demo"] for w in client.get("/api/exposure").json()["watches"])
    real = client.post(
        "/api/cases", json={"title": "Real case", "purpose": "Our own work, kept after the demo", "confirmed": True}
    )
    assert real.status_code == 201

    assert client.delete("/api/demo").status_code == 204
    assert client.get("/api/demo").json()["loaded"] is False
    assert client.get(f"/api/investigation/{demo_id}").status_code == 404
    assert not any(r["target"] == "acme-corp.example" for r in client.get("/api/ratings").json()["organisations"])
    assert not any(w["demo"] for w in client.get("/api/exposure").json()["watches"])
    assert [c["title"] for c in client.get("/api/cases").json()] == ["Real case"]
    assert "demo.remove" in {e["action"] for e in client.get("/api/audit").json()}


def test_only_admins_remove_the_demo(client):
    client.post("/api/demo")
    analyst = client.post("/api/keys", json={"name": "a", "role": "analyst"}).json()["key"]
    assert client.delete("/api/demo", headers={"Authorization": f"Bearer {analyst}"}).status_code == 403
    assert client.get("/api/demo").json()["loaded"] is True


def test_deleting_an_investigation_removes_its_rating(client):
    demo_id = client.post("/api/demo").json()["investigation_id"]
    assert any(r["investigation_id"] == demo_id for r in client.get("/api/ratings").json()["organisations"])
    assert client.delete(f"/api/investigation/{demo_id}").status_code == 204
    assert not any(r["investigation_id"] == demo_id for r in client.get("/api/ratings").json()["organisations"])


@pytest.mark.parametrize(
    "link",
    [
        "https://www.linkedin.com/in/someone/",
        "linkedin.com/in/someone",
        "https://www.instagram.com/someone",
        "https://acme.com/about?x=1",
    ],
)
def test_the_infrastructure_scanner_refuses_profile_and_page_links(client, link):
    r = client.post("/api/scan", json={**SCAN, "target": link})
    assert r.status_code == 422 and "Investigate a person" in r.json()["detail"]


def test_a_website_address_is_scanned_as_its_domain(client):
    r = client.post("/api/scan", json={**SCAN, "target": "https://acme-corp.example/", "modules": ["dns_recon"]})
    assert r.status_code in (200, 201, 202)
    assert client.get(f"/api/investigation/{r.json()['investigation_id']}").json()["target"] == "acme-corp.example"


@pytest.mark.parametrize("target, rated", [
    ("acme.com", True), ("sub.acme.co.uk", True), ("8.8.8.8", True), ("2001:db8::1", True),
    ("https://www.linkedin.com/in/someone/", False), ("someuser", False), ("user@acme.com", False),
    ("+44 20 7946 0000", False), ("1.2.3", False),
])  # fmt: skip
def test_only_domains_and_ips_are_rated(target, rated):
    assert rateable(target) is rated


def test_the_top_bar_names_the_person(client):
    me = client.get("/api/me").json()
    assert me["display_name"] == me["name"]  # an API key: its name
