"""1.247.0: MISP and OpenCTI connections: look a case's indicators up, report MISP sightings back, send a case to
MISP. No real platform is ever contacted: every request is scripted."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Investigation, InvestigationStatus, ScanConfig
from argus.notify import integrations
from argus.notify import threat_platforms as tp
from argus.notify.channels import ChannelConfigError, validate
from argus.notify.transport import Reply
from tests.test_integrations import ENV, ScriptedTransport

MISP = {"url": "https://misp.acme.example", "api_key": "misp-automation-key-0123456789"}
OPENCTI = {"url": "https://opencti.acme.example/graphql", "api_token": "0f9b1c2d-opencti-token-0123"}
ATTR = "5f0e7b8a-1c2d-4e3f-9a8b-7c6d5e4f3a2b"
OBS = "8a7b6c5d-4e3f-4a1b-9c8d-7e6f5a4b3c2d"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def graph(inv_id="inv_tp"):
    g = IntelligenceGraph(inv_id)
    for kind, value, md in [
        (EntityType.DOMAIN, "Evil-Login.example", {}),
        (EntityType.SUBDOMAIN, "mail.evil-login.example", {}),
        (EntityType.IP_ADDRESS, "203.0.113.7", {}),
        (EntityType.IP_ADDRESS, "not-an-ip", {}),
        (EntityType.EMAIL, "Phish@evil-login.example", {}),
        (EntityType.URL, "https://evil-login.example/%login", {}),
        (EntityType.ASN, "as64500", {}),
        (EntityType.VULNERABILITY, "cve-2024-3400", {}),
        (EntityType.CERTIFICATE, "cert", {"sha256_fingerprint": "AB:" * 31 + "AB"}),
        (EntityType.PERSON, "Ana Example", {}),
        (EntityType.USERNAME, "ana", {}),
    ]:
        g.add_entity(Entity.create(kind, value, metadata=md))
    return g


def misp_secrets(**extra):
    return {**validate("misp", {**MISP, **extra}, allow_private=False)[1]}


def opencti_secrets():
    return validate("opencti", OPENCTI, allow_private=False)[1]


# ---------------------------------------------------------------------------- what is looked up
def test_indicators_are_the_entities_a_platform_can_know_normalised_once_each():
    found = {(i.misp_type, i.value) for i in tp.indicators(graph())}
    assert found == {
        ("domain", "evil-login.example"), ("hostname", "mail.evil-login.example"), ("ip-dst", "203.0.113.7"),
        ("email-src", "phish@evil-login.example"), ("url", "https://evil-login.example/%login"), ("AS", "AS64500"),
        ("vulnerability", "CVE-2024-3400"), ("x509-fingerprint-sha256", "ab" * 32),
    }  # fmt: skip
    assert len(tp.indicators(graph(), limit=3)) == 3


def test_connections_are_validated_and_take_no_alerts():
    public, secrets = validate("misp", MISP, allow_private=False)
    assert public == {"destination": MISP["url"], "host": "misp.acme.example", "distribution": 0,
                      "sharing": "Your organisation only", "report_sightings": False}  # fmt: skip
    assert secrets["api_key"] == MISP["api_key"] and MISP["api_key"] not in json.dumps(public)
    assert validate("misp", {**MISP, "distribution": 2, "report_sightings": True}, allow_private=False)[0][
        "sharing"] == "Connected communities"  # fmt: skip
    assert validate("opencti", OPENCTI, allow_private=False)[0]["destination"] == "https://opencti.acme.example"
    for kind, config, message in [
        ("misp", {**MISP, "distribution": 4}, "distribution 0 to 3"),
        ("misp", {**MISP, "distribution": "x"}, "distribution 0 to 3"),
        ("misp", {**MISP, "url": "https://192.168.1.5"}, "public internet"),
        ("misp", {**MISP, "api_key": ""}, "Enter the API key"),
        ("opencti", {**OPENCTI, "api_token": "short"}, "doesn't look right"),
    ]:
        with pytest.raises(ChannelConfigError, match=message):
            validate(kind, config, allow_private=False)


async def test_the_connection_test_checks_the_version():
    transport = ScriptedTransport([("GET", "/servers/getVersion", Reply(200, data={"version": "2.5.2"}))])
    result = await integrations.misp(transport, misp_secrets(), {"type": "notification.test"})
    assert result.ok and result.reference == "Connected to MISP 2.5.2"
    assert transport.calls[0]["headers"]["Authorization"] == MISP["api_key"]  # MISP takes the raw key
    transport = ScriptedTransport([("POST", "/graphql", Reply(200, data={"data": {"about": {"version": "6.4.1"}}}))])
    result = await integrations.opencti(transport, opencti_secrets(), {"type": "notification.test"})
    assert result.ok and result.reference == "Connected to OpenCTI 6.4.1"
    assert transport.calls[0]["headers"]["Authorization"] == f"Bearer {OPENCTI['api_token']}"
    denied = ScriptedTransport([("POST", "/graphql", Reply(200, data={"errors": [{"message": "Unauthorized"}]}))])
    assert not (await integrations.opencti(denied, opencti_secrets(), {"type": "notification.test"})).ok
    nothing = ScriptedTransport([])
    assert (await integrations.misp(nothing, misp_secrets(), {"type": "alert.raised"})).ok and not nothing.calls


# ---------------------------------------------------------------------------- MISP
def misp_attribute(value, uuid=ATTR, **extra):
    return {"value": value, "type": "domain", "uuid": uuid, "event_id": "42", "to_ids": True,
            "Event": {"id": "42", "info": "Phishing kit\x1b[2J targeting banks", "Tag": [{"name": "tlp:green"}]},
            "Tag": [{"name": "misp-galaxy:threat-actor=\"X\""}], **extra}  # fmt: skip


async def test_misp_lookup_keeps_only_exact_values():
    items = tp.indicators(graph())
    transport = ScriptedTransport([("POST", "/attributes/restSearch", Reply(200, data={"response": {"Attribute": [
        misp_attribute("evil-login.example"),
        misp_attribute("https://evil-login.example/xlogin", uuid="11111111-1111-4111-8111-111111111111"),  # % wildcard
        misp_attribute("203.0.113.7", uuid="../../users/delete"),
    ]}}))])  # fmt: skip
    found = await tp.misp_lookup(transport, misp_secrets(), items)
    assert not found.error and set(found.hits) == {"evil-login.example", "203.0.113.7"}
    [hit] = found.hits["evil-login.example"]
    assert hit.ref == ATTR and hit.link == "https://misp.acme.example/events/view/42"
    assert hit.title == "Phishing kit [2J targeting banks" and hit.detail == "for detection (to_ids)"
    assert hit.tags == ('misp-galaxy:threat-actor="X"', "tlp:green")
    assert found.hits["203.0.113.7"][0].ref == ""  # not a UUID: never put in a sighting URL
    query = json.loads(transport.calls[0]["body"])
    assert query["returnFormat"] == "json" and "evil-login.example" in query["value"] and query["page"] == 1


async def test_misp_lookup_reports_what_went_wrong():
    for reply, message in [(Reply(403, data={"message": "Authentication failed."}), "refused the request: HTTP 403: check the API key"),
                           (Reply(200, data=None), "couldn't read")]:  # fmt: skip
        found = await tp.misp_lookup(ScriptedTransport([("POST", "/restSearch", reply)]), misp_secrets(),
                                     tp.indicators(graph()))  # fmt: skip
        assert message in found.error and not found.hits


async def test_misp_sightings_go_to_the_attribute_by_uuid():
    transport = ScriptedTransport([("POST", f"/sightings/add/{ATTR}", Reply(200, data={"Sighting": {}}))])
    assert (await tp.misp_sighting(transport, misp_secrets(), ATTR, NOW)).ok
    assert json.loads(transport.calls[0]["body"]) == {"type": 0, "source": "Argus", "timestamp": int(NOW.timestamp())}
    refused = ScriptedTransport([])
    assert not (await tp.misp_sighting(refused, misp_secrets(), "../x", NOW)).ok and not refused.calls


async def test_a_case_becomes_one_unpublished_misp_event_and_later_sends_add_only_whats_new():
    items = tp.indicators(graph())
    event_uuid = tp.misp_event_uuid("ws_default", "inv_tp", "chn_1")
    assert (
        event_uuid
        == tp.misp_event_uuid("ws_default", "inv_tp", "chn_1")
        != tp.misp_event_uuid("ws_x", "inv_tp", "chn_1")
    )
    first = ScriptedTransport([
        ("POST", "/events/restSearch", Reply(200, data={"response": []})),
        ("POST", "/events/add", Reply(200, data={"Event": {"id": "77", "uuid": event_uuid}})),
    ])  # fmt: skip
    result = await tp.misp_push(first, misp_secrets(distribution=1), event_uuid=event_uuid, info="Argus: acme",
                                date="2026-12-20", items=items)  # fmt: skip
    assert result.ok and result.reference == f"Event 77 created with {len(items)} indicators"
    event = json.loads(first.calls[1]["body"])["Event"]
    assert event["uuid"] == event_uuid and event["published"] is False and event["distribution"] == 1
    assert event["Tag"] == [{"name": "tlp:amber"}]
    assert all(a["to_ids"] is False and a["distribution"] == 5 for a in event["Attribute"])

    have = [{"type": i.misp_type, "value": i.value} for i in items[:-1]]
    again = ScriptedTransport([
        ("POST", "/events/restSearch", Reply(200, data={"response": [{"Event": {"id": "77", "uuid": event_uuid,
                                                                                "Attribute": have}}]})),
        ("POST", f"/attributes/add/{event_uuid}", Reply(200, data={"Attribute": {}})),
    ])  # fmt: skip
    result = await tp.misp_push(again, misp_secrets(), event_uuid=event_uuid, info="x", date="2026-12-20", items=items)
    assert result.ok and result.reference == "Event 77: 1 new indicators"
    assert json.loads(again.calls[1]["body"])["Attribute"]["value"] == items[-1].value


# ---------------------------------------------------------------------------- OpenCTI
async def test_opencti_lookup_batches_searches_and_keeps_only_exact_values():
    items = tp.indicators(graph())
    node = {"id": OBS, "entity_type": "Domain-Name", "observable_value": "evil-login.example", "x_opencti_score": 80,
            "objectLabel": [{"value": "phishing"}], "createdBy": {"name": "CERT-EU"}}  # fmt: skip
    near = {**node, "id": "22222222-2222-4222-8222-222222222222", "observable_value": "evil-login.example.org"}
    at = next(n for n, i in enumerate(items) if i.value == "evil-login.example")
    data = {f"v{n}": {"edges": []} for n in range(len(items))}
    data[f"v{at}"] = {"edges": [{"node": node}, {"node": near}]}
    transport = ScriptedTransport([("POST", "/graphql", Reply(200, data={"data": data}))])
    found = await tp.opencti_lookup(transport, opencti_secrets(), items)
    assert not found.error and list(found.hits) == ["evil-login.example"]
    [hit] = found.hits["evil-login.example"]
    assert hit.title == "Domain-Name known to OpenCTI (from CERT-EU)" and hit.score == 80 and hit.tags == ("phishing",)
    assert hit.link == f"https://opencti.acme.example/dashboard/observations/observables/{OBS}"
    request = json.loads(transport.calls[0]["body"])
    assert (
        request["variables"][f"s{at}"] == "evil-login.example"
        and f"stixCyberObservables(search: $s{at}" in request["query"]
    )
    assert "evil-login" not in request["query"]  # values travel as variables, never inside the query text
    errors = ScriptedTransport([("POST", "/graphql", Reply(200, data={"errors": [{"message": "Bad filter"}]}))])
    assert (await tp.opencti_lookup(errors, opencti_secrets(), items)).error == "OpenCTI: Bad filter"


# ---------------------------------------------------------------------------- through the API
@pytest.fixture
def case(make_client):
    client = make_client(**ENV)

    async def seed():
        repo = client.app.state.repo
        await repo.save_investigation(Investigation(id="inv_tp", name="inv_tp", status=InvestigationStatus.COMPLETED,
                                                    config=ScanConfig(target="evil-login.example",
                                                                      target_type=EntityType.DOMAIN)))  # fmt: skip
        await repo.save_graph(graph())

    client.portal.call(seed)
    return client


def _connect(client, kind, config, name):
    created = client.post("/api/notifications/channels", json={"name": name, "type": kind, "destination": config})
    assert created.status_code == 201, created.text
    return created.json()


def test_a_lookup_keeps_matches_tags_entities_and_reports_each_sighting_once(case):
    misp = _connect(case, "misp", {**MISP, "report_sightings": True}, "SOC MISP")
    opencti = _connect(case, "opencti", OPENCTI, "OpenCTI")
    assert case.get("/api/investigation/inv_tp/intel").json()["connections"][1]["can_send"] is True
    items = tp.indicators(graph())
    misp_reply = Reply(200, data={"response": {"Attribute": [misp_attribute("evil-login.example")]}})
    opencti_reply = Reply(200, data={"data": {f"v{n}": {"edges": []} for n in range(len(items))}})
    case.app.state.intel_transport = ScriptedTransport([  # connections run in name order: OpenCTI, SOC MISP
        ("POST", "/graphql", opencti_reply), ("POST", "/attributes/restSearch", misp_reply),
        ("POST", f"/sightings/add/{ATTR}", Reply(200, data={})),
    ])  # fmt: skip
    looked = case.post("/api/investigation/inv_tp/intel/lookup", json={})
    assert looked.status_code == 200, looked.text
    body = looked.json()
    results = {r["type"]: r for r in body["results"]}
    assert results["misp"]["matched"] == 1 and results["misp"]["sighted"] == 1 and results["opencti"]["matched"] == 0
    [match] = body["matches"]
    assert match["value"] == "evil-login.example" and match["channel_id"] == misp["id"] and match["sighted_at"]
    domain = next(i for i in items if i.value == "evil-login.example")
    [annotation] = case.get("/api/annotations").json()
    assert annotation["entity_id"] == domain.entity_id and annotation["tags"] == ["misp"]
    [entry] = case.get("/api/audit", params={"action": "investigation.intel_lookup"}).json()
    assert entry["details"]["indicators"] == len(items)

    case.app.state.intel_transport = ScriptedTransport([
        ("POST", "/graphql", opencti_reply), ("POST", "/attributes/restSearch", misp_reply),
    ])  # fmt: skip
    # (and no second sighting)
    again = case.post("/api/investigation/inv_tp/intel/lookup", json={"channel_ids": [misp["id"], opencti["id"]]})
    assert again.status_code == 200 and {r["type"]: r["sighted"] for r in again.json()["results"]}["misp"] == 0
    assert not case.app.state.intel_transport.script

    case.app.state.intel_transport = ScriptedTransport([
        ("POST", "/graphql", opencti_reply),
        ("POST", "/attributes/restSearch", Reply(200, data={"response": {"Attribute": []}})),
    ])  # fmt: skip
    gone = case.post("/api/investigation/inv_tp/intel/lookup", json={}).json()
    assert gone["matches"] == []  # MISP no longer knows it


def test_a_failed_lookup_keeps_what_was_known(case):
    misp = _connect(case, "misp", MISP, "SOC MISP")
    case.app.state.intel_transport = ScriptedTransport([("POST", "/restSearch", Reply(200, data={"response": {
        "Attribute": [misp_attribute("evil-login.example")]}}))])  # fmt: skip
    assert len(case.post("/api/investigation/inv_tp/intel/lookup", json={}).json()["matches"]) == 1
    case.app.state.intel_transport = ScriptedTransport([("POST", "/restSearch", Reply(500, data={}))])
    body = case.post("/api/investigation/inv_tp/intel/lookup", json={"channel_ids": [misp["id"]]}).json()
    assert body["results"][0]["ok"] is False and len(body["matches"]) == 1


def test_sending_a_case_to_misp_is_audited_and_only_for_misp(case):
    misp = _connect(case, "misp", MISP, "SOC MISP")
    opencti = _connect(case, "opencti", OPENCTI, "OpenCTI")
    case.app.state.intel_transport = ScriptedTransport([
        ("POST", "/events/restSearch", Reply(200, data={"response": []})),
        ("POST", "/events/add", Reply(200, data={"Event": {"id": "9"}})),
    ])  # fmt: skip
    sent = case.post(f"/api/investigation/inv_tp/intel/{misp['id']}/push")
    assert sent.status_code == 200, sent.text
    assert sent.json()["reference"].startswith("Event 9 created")
    [entry] = case.get("/api/audit", params={"action": "investigation.export"}).json()
    assert entry["details"]["format"] == "misp" and entry["details"]["event_uuid"] == sent.json()["event_uuid"]
    assert case.post(f"/api/investigation/inv_tp/intel/{opencti['id']}/push").status_code == 422
    assert case.post("/api/investigation/inv_tp/intel/chn_nope/push").status_code == 404
    assert case.post("/api/investigation/inv_missing/intel/lookup", json={}).status_code == 404


def test_without_a_connection_a_lookup_says_so_and_alerts_never_reach_one(case):
    assert case.post("/api/investigation/inv_tp/intel/lookup", json={}).status_code == 409
    _connect(case, "misp", MISP, "SOC MISP")

    async def raise_alert():
        return await case.app.state.monitors.create_alert(
            monitor_id="mon_1", investigation_id="inv_2", previous_investigation_id="inv_1", target="acme.com",
            severity="critical", headline="acme.com: new attack path", summary={"summary": {}},
            workspace_id="ws_default")  # fmt: skip

    case.portal.call(raise_alert)
    assert case.get("/api/notifications/deliveries").json() == []
    caps = case.get("/api/notifications/capabilities").json()
    assert caps["intel"] == ["misp", "opencti"] and "misp" in caps["types"]


def test_deleting_the_scan_or_the_connection_removes_its_matches(case):
    misp = _connect(case, "misp", MISP, "SOC MISP")
    case.app.state.intel_transport = ScriptedTransport([("POST", "/restSearch", Reply(200, data={"response": {
        "Attribute": [misp_attribute("evil-login.example")]}}))])  # fmt: skip
    case.post("/api/investigation/inv_tp/intel/lookup", json={})

    async def count():
        return len(await case.app.state.intel_matches.list(workspace_id="ws_default", investigation_id="inv_tp"))

    assert case.portal.call(count) == 1
    assert case.delete(f"/api/notifications/channels/{misp['id']}").status_code in (200, 204)
    assert case.portal.call(count) == 0

    misp = _connect(case, "misp", MISP, "SOC MISP")
    case.app.state.intel_transport = ScriptedTransport([("POST", "/restSearch", Reply(200, data={"response": {
        "Attribute": [misp_attribute("evil-login.example")]}}))])  # fmt: skip
    case.post("/api/investigation/inv_tp/intel/lookup", json={})
    assert case.portal.call(count) == 1

    async def delete_scan():
        return await case.app.state.repo.delete_investigation("inv_tp")

    assert case.portal.call(delete_scan) is True
    assert case.portal.call(count) == 0
