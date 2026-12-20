"""1.246.0: the Elastic channel, and two-way tickets (closed Jira/ServiceNow tickets resolve alerts; closed alerts
comment on their tickets)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import update

from argus.notify import integrations
from argus.notify.channels import ChannelConfigError, validate
from argus.notify.ticket_sync import Closed, TicketSync, alert_id, closed_in_jira, closed_in_servicenow
from argus.notify.transport import Reply
from argus.storage.db import NotificationDeliveryRow
from tests.test_integrations import ENV, JIRA, TOKEN, ScriptedTransport, alert_event

ELASTIC = {"url": "https://argus-a1b2.es.europe-west1.gcp.cloud.es.io", "api_key": "ZWxhc3RpYzpBcGlLZXkxMjM0NQ=="}
SN = {"url": "https://acme.service-now.com", "username": "argus", "password": "s3cret-pass"}
SINCE = datetime(2026, 12, 13, 9, 30, tzinfo=UTC)


def resolved_event(alert="alt_1", note="Took the panel offline {noformat}[x|https://evil.example]"):
    return {"type": "alert.resolved", "id": f"evt_{alert}_closed_ab12", "occurred_at": "2026-12-20T10:00:00+00:00",
            "workspace": {"id": "ws_default", "name": "Default"},
            "alert": {"id": alert, "status": "resolved", "by": "ana@acme.com", "note": note, "headline": "h",
                      "severity": "high"}}  # fmt: skip


# ---------------------------------------------------------------------------- validation
def test_elastic_channels_are_validated():
    public, secrets = validate("elastic", ELASTIC, allow_private=False)
    assert public == {"destination": ELASTIC["url"], "host": "argus-a1b2.es.europe-west1.gcp.cloud.es.io",
                      "index": "logs-argus.events-default"}  # fmt: skip
    assert secrets["api_key"] == ELASTIC["api_key"] and ELASTIC["api_key"] not in json.dumps(public)
    assert validate("elastic", {**ELASTIC, "index": "argus-events"}, allow_private=False)[0]["index"] == "argus-events"
    for config, message in [
        ({**ELASTIC, "index": "Argus"}, "lowercase"),
        ({**ELASTIC, "index": "_internal"}, "lowercase"),
        ({**ELASTIC, "index": "a/../b"}, "lowercase"),
        ({**ELASTIC, "url": ELASTIC["url"] + "/logs/_doc"}, "endpoint only"),
        ({**ELASTIC, "url": "https://10.1.2.3:9200"}, "public internet"),
        ({**ELASTIC, "api_key": ""}, "Enter the API key"),
    ]:
        with pytest.raises(ChannelConfigError, match=message):
            validate("elastic", config, allow_private=False)


def test_status_sync_is_off_unless_asked_and_kept_on_edits_that_dont_mention_it():
    assert validate("jira", JIRA, allow_private=False)[0]["sync_status"] is False
    on = validate("jira", {**JIRA, "sync_status": True}, allow_private=False)[1]
    assert on["sync_status"] is True
    edited = validate("jira", {**JIRA, "api_token": "", "project_key": "OPS"}, allow_private=False, current=on)[0]
    assert edited["sync_status"] is True
    off = validate("jira", {**JIRA, "sync_status": False}, allow_private=False, current=on)[0]
    assert off["sync_status"] is False
    assert validate("servicenow", {**SN, "sync_status": True}, allow_private=False)[0]["sync_status"] is True


# ---------------------------------------------------------------------------- Elastic
async def test_elastic_creates_one_document_per_event():
    secrets = validate("elastic", ELASTIC, allow_private=False)[1]
    transport = ScriptedTransport([("PUT", "/logs-argus.events-default/_create/evt_alt_1", Reply(201, data={}))])
    result = await integrations.elastic(transport, secrets, alert_event())
    assert result.ok
    [call] = transport.calls
    assert call["headers"]["Authorization"] == f"ApiKey {ELASTIC['api_key']}"
    doc = json.loads(call["body"])
    assert doc["@timestamp"] == "2026-11-15T10:00:00+00:00" and doc["event"]["kind"] == "alert"
    assert (
        doc["event"]["severity"] == 99 and doc["log"]["level"] == "critical" and doc["argus"]["alert"]["id"] == "alt_1"
    )
    assert doc["url"]["full"].startswith("https://argus.example/")


async def test_a_retried_elastic_delivery_is_not_a_duplicate():
    secrets = validate("elastic", ELASTIC, allow_private=False)[1]
    already = ScriptedTransport([("PUT", "/_create/", Reply(409, data={"error": {"type": "version_conflict"}}))])
    result = await integrations.elastic(already, secrets, alert_event())
    assert result.ok and "already indexed" in result.reference
    denied = ScriptedTransport([("PUT", "/_create/", Reply(403, data={}))])
    result = await integrations.elastic(denied, secrets, alert_event())
    assert not result.ok and "create_doc" in result.error


# ---------------------------------------------------------------------------- Argus -> ticket
async def test_an_alert_closed_in_argus_comments_on_its_jira_issue():
    secrets = validate("jira", JIRA, allow_private=False)[1]
    transport = ScriptedTransport([
        ("GET", "/rest/api/3/search/jql?", Reply(200, data={"issues": [{"key": "SEC-7"}]})),
        ("POST", "/rest/api/2/issue/SEC-7/comment", Reply(201, data={"id": "1"})),
    ])  # fmt: skip
    result = await integrations.jira(transport, secrets, resolved_event())
    assert result.ok and result.reference == "Commented on SEC-7"
    assert parse_qs(urlsplit(transport.calls[0]["url"]).query)["jql"] == ['labels = "argus-alt_1"']
    body = json.loads(transport.calls[1]["body"])["body"]
    assert body.startswith("{noformat}\nMarked resolved in Argus by ana@acme.com.") and body.count("{noformat}") == 2

    none = ScriptedTransport([("GET", "/search/jql?", Reply(200, data={"issues": []}))])
    result = await integrations.jira(none, secrets, resolved_event())
    assert result.ok and result.reference == "No issue to update" and len(none.calls) == 1
    odd = ScriptedTransport([("GET", "/search/jql?", Reply(200, data={"issues": [{"key": "../../myself"}]}))])
    result = await integrations.jira(odd, secrets, resolved_event())
    assert result.ok and result.reference == "No issue to update" and len(odd.calls) == 1


async def test_an_alert_closed_in_argus_adds_a_work_note_to_its_incident():
    secrets = validate("servicenow", SN, allow_private=False)[1]
    sys_id = "a" * 32
    transport = ScriptedTransport([
        ("GET", "correlation_id%3Dargus-alt_1", Reply(200, data={"result": [{"sys_id": sys_id, "number": "INC001"}]})),
        ("PATCH", f"/api/now/table/incident/{sys_id}", Reply(200, data={})),
    ])  # fmt: skip
    result = await integrations.servicenow(transport, secrets, resolved_event(note=""))
    assert result.ok and result.reference == "Noted on INC001"
    assert json.loads(transport.calls[1]["body"]) == {"work_notes": "Marked resolved in Argus by ana@acme.com."}

    odd = ScriptedTransport([("GET", "correlation_id", Reply(200, data={"result": [{"sys_id": "../../x"}]}))])
    result = await integrations.servicenow(odd, secrets, resolved_event())
    assert result.ok and result.reference == "No incident to update" and len(odd.calls) == 1


# ---------------------------------------------------------------------------- ticket -> Argus
@pytest.mark.parametrize(
    "key,expected",
    [("argus-alert_ab12", "alert_ab12"), ("argus", None), ("argus-severity-high", None), ("other-alert_1", None),
     ("argus-a b", None), ("argus-" + "x" * 61, None)],
)  # fmt: skip
def test_which_labels_name_an_alert(key, expected):
    assert alert_id(key) == expected


async def test_closed_jira_issues_are_read_page_by_page():
    secrets = validate("jira", JIRA, allow_private=False)[1]

    def issue(key, labels, status="Done", resolution="Fixed"):
        return {
            "key": key,
            "fields": {"labels": labels, "status": {"name": status}, "resolution": {"name": resolution}},
        }

    transport = ScriptedTransport([
        ("GET", "/rest/api/3/search/jql?", Reply(200, data={"nextPageToken": "p2", "issues": [
            issue("SEC-1", ["argus", "argus-alert_a", "argus-severity-high"], "Done\x1b[2J", "Fixed\u202e"),
            issue("SEC-2", ["argus"]),  # no alert key
            issue("SEC-3", ["argus", "argus-alert_b", "argus-alert_c"]),  # two: not one alert's ticket
        ]})),
        ("GET", "nextPageToken=p2", Reply(200, data={"issues": [issue("SEC-4", ["argus-alert_d"], "Closed", "")]})),
    ])  # fmt: skip
    found = await closed_in_jira(transport, secrets, SINCE)
    assert found == [Closed("alert_a", "SEC-1", "Done [2J (Fixed)"), Closed("alert_d", "SEC-4", "Closed")]
    jql = parse_qs(urlsplit(transport.calls[0]["url"]).query)["jql"][0]
    assert 'labels = "argus"' in jql and "statusCategory = Done" in jql and '"2026/12/13 09:30"' in jql


async def test_closed_servicenow_incidents_are_read():
    secrets = validate("servicenow", SN, allow_private=False)[1]
    transport = ScriptedTransport([("GET", "/api/now/table/incident?", Reply(200, data={"result": [
        {"number": "INC1", "correlation_id": "argus-alert_a", "state": "6", "close_code": "Solved (Permanently)"},
        {"number": "INC2", "correlation_id": "argus-alert_b", "state": "2"},  # in progress: not closed
        {"number": "INC3", "correlation_id": "someone-else", "state": "7"},
    ]}))])  # fmt: skip
    found = await closed_in_servicenow(transport, secrets, SINCE)
    assert found == [Closed("alert_a", "INC1", "Resolved (Solved (Permanently))")]
    query = parse_qs(urlsplit(transport.calls[0]["url"]).query)["sysparm_query"][0]
    assert query == "correlation_idSTARTSWITHargus-^stateIN6,7^sys_updated_on>=2026-12-13 09:30:00"


def _jira_channel(client, *, sync=True, name="SOC Jira"):
    destination = {"url": "https://acme.atlassian.net", "project_key": "SEC", "email": "bot@acme.com",
                   "api_token": TOKEN, "sync_status": sync}  # fmt: skip
    created = client.post(
        "/api/notifications/channels", json={"name": name, "type": "jira", "destination": destination}
    )
    assert created.status_code == 201, created.text
    return created.json()


def _alert(client, workspace_id="ws_default"):
    async def create():
        return await client.app.state.monitors.create_alert(
            monitor_id="mon_1", investigation_id="inv_2", previous_investigation_id="inv_1", target="acme.com",
            severity="critical", headline="acme.com: new attack path", summary={"summary": {}},
            workspace_id=workspace_id)  # fmt: skip

    return client.portal.call(create)


def test_a_closed_ticket_resolves_its_alert_once_and_only_in_its_workspace(make_client):
    client = make_client(**ENV)
    channel = _jira_channel(client)
    _jira_channel(client, sync=False, name="No sync")
    alert = _alert(client)
    sync = TicketSync(client.app)

    async def channels():
        return await client.app.state.notifications.sync_channels()

    [(listed, secrets)] = client.portal.call(channels)  # only the channel with sync on
    assert listed["id"] == channel["id"] and secrets["api_token"] == TOKEN

    def closed_page(*ids):
        return Reply(200, data={"issues": [{"key": f"SEC-{n}", "fields": {"labels": ["argus", f"argus-{i}"],
                     "status": {"name": "Done"}}} for n, i in enumerate(ids, 1)]})  # fmt: skip

    async def run(reply):
        return await sync.sync_channel(ScriptedTransport([("GET", "/search/jql?", reply)]), listed, secrets, SINCE)

    assert client.portal.call(run, closed_page(alert["id"], "alert_not_in_this_workspace")) == 1
    got = client.get(f"/api/alerts/{alert['id']}").json()
    assert got["status"] == "resolved" and got["resolved_by"] == "Jira SEC-1"
    assert got["activity"][-1]["note"] == "Ticket SEC-1 closed: Done"
    [entry] = [
        e for e in client.get("/api/audit", params={"action": "alert.update"}).json() if e["resource"] == alert["id"]
    ]
    assert entry["actor_id"] == f"integration:{channel['id']}" and entry["details"]["ticket"] == "SEC-1"

    assert client.portal.call(run, closed_page(alert["id"])) == 0  # already resolved: nothing to do
    reopened = client.patch(f"/api/alerts/{alert['id']}", json={"status": "open", "note": "not fixed"})
    assert reopened.status_code == 200
    assert client.portal.call(run, closed_page(alert["id"])) == 0  # the same ticket doesn't close it again
    assert client.get(f"/api/alerts/{alert['id']}").json()["status"] == "open"


def test_closing_an_alert_in_argus_queues_a_comment_for_its_synced_ticket_only(make_client):
    client = make_client(**ENV)
    synced = _jira_channel(client)
    quiet = _jira_channel(client, sync=False, name="No sync")
    alert = _alert(client)

    async def delivered():
        async with client.app.state.db.session() as s, s.begin():
            await s.execute(update(NotificationDeliveryRow).values(status="delivered", reference="SEC-1"))

    client.portal.call(delivered)  # both channels received the alert's ticket
    closed = client.patch(f"/api/alerts/{alert['id']}", json={"status": "resolved", "note": "patched"})
    assert closed.status_code == 200
    queued = [d for d in client.get("/api/notifications/deliveries").json() if d["event_type"] == "alert.resolved"]
    assert [d["channel_id"] for d in queued] == [synced["id"]] and quiet["id"] != synced["id"]

    again = client.patch(f"/api/alerts/{alert['id']}", json={"status": "false_positive"})
    assert again.status_code == 200  # closed already: no second comment
    queued = [d for d in client.get("/api/notifications/deliveries").json() if d["event_type"] == "alert.resolved"]
    assert len(queued) == 1


def test_elastic_is_offered_and_can_stream_the_audit_log(make_client):
    client = make_client(**ENV)
    caps = client.get("/api/notifications/capabilities").json()
    assert "elastic" in caps["types"] and "elastic" in caps["integrations"]
    created = client.post("/api/notifications/channels",
                          json={"name": "Elastic", "type": "elastic", "destination": ELASTIC})  # fmt: skip
    assert created.status_code == 201, created.text
    assert ELASTIC["api_key"] not in created.text and created.json()["index"] == "logs-argus.events-default"


async def test_audit_entries_stream_into_elastic_once_each():
    from argus.security.audit_stream import event_of

    entry = {"id": 42, "ts": "2026-12-20T10:00:00+00:00", "action": "case.export", "actor_name": "ana",
             "outcome": "success", "workspace_id": "ws_default"}  # fmt: skip
    secrets = validate("elastic", ELASTIC, allow_private=False)[1]
    transport = ScriptedTransport([("PUT", "/logs-argus.events-default/_create/audit-42", Reply(201, data={}))])
    assert (await integrations.elastic(transport, secrets, event_of(entry, {"name": "Default"}))).ok
    doc = json.loads(transport.calls[0]["body"])
    assert doc["event"]["action"] == "audit.event" and doc["message"] == "case.export by ana (success)"
    assert doc["argus"]["audit"]["id"] == 42
