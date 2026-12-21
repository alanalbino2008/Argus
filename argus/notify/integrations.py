"""Integrations: alerts become Jira issues or ServiceNow incidents; events flow into Splunk, Sentinel or Elastic.

Each sender returns a :class:`~argus.notify.transport.Result`, so integrations get the outbox's
retries, backoff and delivery log for free.

**Exactly one ticket per alert.** Deliveries are at-least-once: if Jira creates the issue but
the response is lost (timeout), the delivery is retried. So before creating, the sender looks
for a ticket already carrying the alert's correlation key - a Jira label ``argus-<alert id>``
or a ServiceNow ``correlation_id`` - and reports that one instead of creating a duplicate.

**Untrusted text.** Alert text contains names found on the internet. Jira descriptions put it
in a ``{noformat}`` block (no links, mentions or macros can be injected); ServiceNow fields are
plain text; SIEMs receive JSON. Error messages quote only short, specific fields of the
receiver's error response, never the response itself.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlencode

from argus.notify.channels import SPLUNK_PATH
from argus.notify.transport import Reply, Result, Transport, classify

SN_PRIORITY = {"critical": ("1", "1"), "high": ("1", "2"), "medium": ("2", "2"), "low": ("3", "3")}  # impact, urgency
TOKEN_MARGIN = 300.0


_INVISIBLE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def _clean(text: Any, limit: int) -> str:
    """One line of plain text: control and direction-changing characters become spaces, runs of spaces one."""
    return re.sub(r"\s+", " ", _INVISIBLE.sub(" ", str(text))).strip()[:limit]


def correlation_key(event: dict[str, Any]) -> str:
    return "argus-" + re.sub(r"[^A-Za-z0-9_-]", "", str(event["alert"]["id"]))[:60]


def ticket(event: dict[str, Any]) -> dict[str, Any]:
    """The summary and plain-text body of a ticket for an ``alert.raised`` event."""
    alert = event["alert"]
    counts = alert.get("counts") or {}
    lines = [alert["headline"], "", f"Severity: {alert['severity']}", f"Target: {alert['target']}",
             f"Workspace: {event['workspace'].get('name')}"]  # fmt: skip
    if counts:
        lines.append("Changes: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in counts.items() if v is not None))
    if alert.get("new_paths"):
        lines += ["", "New attack paths:", *(f"- {p['title']} ({p['severity']})" for p in alert["new_paths"])]
    lines += ["", f"Argus alert {alert['id']} · investigation {alert['investigation_id']}"]
    return {
        "summary": _clean(f"[Argus] {alert['severity'].upper()}: {alert['headline']}", 240),
        "text": "\n".join(str(x) for x in lines)[:20000],
        "url": alert.get("url"),
    }


def _error_detail(data: Any) -> str:
    """A short, specific message from a receiver's JSON error (never the raw body)."""
    if not isinstance(data, dict):
        return ""
    parts: list[str] = []
    if isinstance(data.get("errorMessages"), list):  # Jira
        parts += [str(m) for m in data["errorMessages"][:2]]
    if isinstance(data.get("errors"), dict):
        parts += [f"{k}: {v}" for k, v in list(data["errors"].items())[:3]]
    error = data.get("error")
    if isinstance(error, dict):  # ServiceNow
        parts.append(str(error.get("message") or ""))
    elif isinstance(error, str):  # OAuth
        description = str(data.get("error_description") or "")
        code = re.match(r"(AADSTS\d+)", description)
        parts.append(f"{error}{f' ({code.group(1)})' if code else ''}")
    if "text" in data and "code" in data:  # Splunk HEC
        parts.append(f"{data['text']} (code {data['code']})")
    return _clean("; ".join(p for p in parts if p), 200)


def _outcome(host: str, reply: Reply | Result, hints: dict[int, str] | None = None) -> Result:
    if isinstance(reply, Result):
        return reply
    detail = _error_detail(reply.data) if not 200 <= reply.status < 300 else ""
    if not detail and hints:
        detail = hints.get(reply.status, "")
    return classify(host, reply, detail)


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _body(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


# ---------------------------------------------------------------------------- Jira
def _jira_text(text: str) -> str:
    # Inside {noformat} nothing is interpreted; only the closing tag itself must not appear.
    return re.sub(r"\{noformat\}", "{ noformat }", text, flags=re.IGNORECASE)


async def jira(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    base, host = secrets["url"], secrets["host"]
    auth = _basic(secrets["email"], secrets["api_token"]) if secrets.get("email") else f"Bearer {secrets['api_token']}"
    headers = {"Authorization": auth, "Accept": "application/json"}
    hints = {401: "check the email address and API token", 403: "the account cannot use this project",
             404: f"project {secrets['project_key']} was not found or is not visible to this account"}  # fmt: skip

    if event["type"] == "notification.test":
        reply = await transport.request(
            "GET", f"{base}/rest/api/2/project/{quote(secrets['project_key'])}", headers=headers, read=True
        )
        result = _outcome(host, reply, hints)
        if not result.ok or not isinstance(reply, Reply):
            return result
        names = [str(t.get("name")) for t in (reply.data or {}).get("issueTypes", []) if isinstance(t, dict)]
        if names and secrets["issue_type"] not in names:
            return Result(False, False, reply.status, f"Project {secrets['project_key']} has no issue type "
                          f"“{secrets['issue_type']}” (it has: {', '.join(names[:8])})")  # fmt: skip
        return Result(True, status_code=reply.status, reference=f"Connected to project {secrets['project_key']}")
    if event["type"] == "alert.resolved":
        return await _jira_resolved(transport, secrets, event, headers, hints)
    if event["type"] != "alert.raised":
        return Result(False, False, error="Jira receives alerts only, not scheduled reports")

    key = correlation_key(event)
    jql = urlencode({"jql": f'labels = "{key}"', "maxResults": 1, "fields": "key"})
    search = f"{base}/rest/api/3/search/jql?{jql}" if secrets.get("cloud") else f"{base}/rest/api/2/search?{jql}"
    found = await transport.request("GET", search, headers=headers, read=True)
    result = _outcome(host, found, hints)
    if not result.ok or not isinstance(found, Reply):
        return result
    issues = (found.data or {}).get("issues") or []
    if issues and isinstance(issues[0], dict) and issues[0].get("key"):
        return Result(True, status_code=found.status, reference=f"{issues[0]['key']} (already existed)")

    t = ticket(event)
    description = f"{{noformat}}\n{_jira_text(t['text'])}\n{{noformat}}"
    if t["url"]:
        description += f"\n[Open in Argus|{t['url']}]"
    fields = {
        "project": {"key": secrets["project_key"]},
        "issuetype": {"name": secrets["issue_type"]},
        "summary": t["summary"],
        "description": description,
        "labels": ["argus", key, f"argus-severity-{event['alert']['severity']}"],
    }
    created = await transport.request(
        "POST", f"{base}/rest/api/2/issue", body=_body({"fields": fields}), headers=headers, read=True
    )
    result = _outcome(host, created, hints)
    if result.ok and isinstance(created, Reply):
        return Result(True, status_code=created.status, reference=str((created.data or {}).get("key") or "") or None)
    return result


def _jira_search(secrets: dict[str, Any], jql: str, fields: str, limit: int, token: str = "", start: int = 0) -> str:
    params: dict[str, Any] = {"jql": jql, "maxResults": limit, "fields": fields}
    if secrets.get("cloud"):
        if token:
            params["nextPageToken"] = token
        return f"{secrets['url']}/rest/api/3/search/jql?{urlencode(params)}"
    return f"{secrets['url']}/rest/api/2/search?{urlencode({**params, 'startAt': start})}"


def resolution_note(event: dict[str, Any]) -> str:
    """What a ticket is told when its alert is closed in Argus (plain text; the caller quotes it)."""
    alert = event["alert"]
    status = "a false positive" if alert.get("status") == "false_positive" else "resolved"
    text = f"Marked {status} in Argus by {_clean(alert.get('by') or 'someone', 128)}."
    if alert.get("note"):
        text += f"\n\n{str(alert['note'])[:2000]}"
    return text


_JIRA_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,49}-[0-9]{1,12}$")


async def _jira_resolved(transport: Transport, secrets: dict[str, Any], event: dict[str, Any],
                         headers: dict[str, str], hints: dict[int, str]) -> Result:  # fmt: skip
    """1.246.0: an alert closed in Argus leaves a comment on its issue (the issue's workflow is the team's own)."""
    host = secrets["host"]
    found = await transport.request("GET", _jira_search(secrets, f'labels = "{correlation_key(event)}"', "key", 1),
                                    headers=headers, read=True)  # fmt: skip
    result = _outcome(host, found, hints)
    if not result.ok or not isinstance(found, Reply):
        return result
    issues = (found.data or {}).get("issues") or []
    issue = str(issues[0].get("key") or "") if issues and isinstance(issues[0], dict) else ""
    if not _JIRA_KEY.match(issue):  # none, or not a key: it goes into a URL path, so nothing else is used
        return Result(True, status_code=found.status, reference="No issue to update")
    body = f"{{noformat}}\n{_jira_text(resolution_note(event))}\n{{noformat}}"
    posted = await transport.request("POST", f"{secrets['url']}/rest/api/2/issue/{quote(issue)}/comment",
                                     body=_body({"body": body}), headers=headers, read=True)  # fmt: skip
    result = _outcome(host, posted, hints)
    return Result(True, status_code=result.status_code, reference=f"Commented on {issue}") if result.ok else result


# ---------------------------------------------------------------------------- ServiceNow
async def servicenow(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    base, host = secrets["url"], secrets["host"]
    headers = {"Authorization": _basic(secrets["username"], secrets["password"]), "Accept": "application/json"}
    hints = {401: "check the user name and password",
             403: "the user needs the itil role (or REST access to the incident table)"}  # fmt: skip
    table = f"{base}/api/now/table/incident"

    if event["type"] == "notification.test":
        reply = await transport.request("GET", f"{table}?sysparm_limit=1&sysparm_fields=sys_id", headers=headers)
        result = _outcome(host, reply, hints)
        return Result(True, status_code=result.status_code, reference="Connected to the incident table") if (
            result.ok) else result  # fmt: skip
    if event["type"] == "alert.resolved":
        return await _servicenow_resolved(transport, secrets, event, headers, hints)
    if event["type"] != "alert.raised":
        return Result(False, False, error="ServiceNow receives alerts only, not scheduled reports")

    key = correlation_key(event)
    query = urlencode({"sysparm_query": f"correlation_id={key}", "sysparm_limit": 1, "sysparm_fields": "number"})
    found = await transport.request("GET", f"{table}?{query}", headers=headers, read=True)
    result = _outcome(host, found, hints)
    if not result.ok or not isinstance(found, Reply):
        return result
    existing = (found.data or {}).get("result") or []
    if existing and isinstance(existing[0], dict) and existing[0].get("number"):
        return Result(True, status_code=found.status, reference=f"{existing[0]['number']} (already existed)")

    t = ticket(event)
    impact, urgency = SN_PRIORITY.get(event["alert"]["severity"], ("2", "2"))
    record = {
        "short_description": t["summary"][:160],
        "description": t["text"] + (f"\n\nOpen in Argus: {t['url']}" if t["url"] else ""),
        "impact": impact,
        "urgency": urgency,
        "correlation_id": key,
        "correlation_display": "Argus",
    }
    if secrets.get("assignment_group"):
        record["assignment_group"] = secrets["assignment_group"]
    created = await transport.request("POST", table, body=_body(record), headers=headers, read=True)
    result = _outcome(host, created, hints)
    if result.ok and isinstance(created, Reply):
        number = ((created.data or {}).get("result") or {}).get("number")
        return Result(True, status_code=created.status, reference=str(number) if number else None)
    return result


async def _servicenow_resolved(transport: Transport, secrets: dict[str, Any], event: dict[str, Any],
                               headers: dict[str, str], hints: dict[int, str]) -> Result:  # fmt: skip
    """1.246.0: an alert closed in Argus adds a work note to its incident."""
    table, host = f"{secrets['url']}/api/now/table/incident", secrets["host"]
    query = urlencode({"sysparm_query": f"correlation_id={correlation_key(event)}", "sysparm_limit": 1,
                       "sysparm_fields": "sys_id,number"})  # fmt: skip
    found = await transport.request("GET", f"{table}?{query}", headers=headers, read=True)
    result = _outcome(host, found, hints)
    if not result.ok or not isinstance(found, Reply):
        return result
    rows = (found.data or {}).get("result") or []
    row = rows[0] if rows and isinstance(rows[0], dict) else {}
    sys_id = str(row.get("sys_id") or "")
    if not re.fullmatch(r"[0-9a-f]{32}", sys_id):
        return Result(True, status_code=found.status, reference="No incident to update")
    patched = await transport.request("PATCH", f"{table}/{sys_id}", body=_body({"work_notes": resolution_note(event)}),
                                      headers=headers, read=True)  # fmt: skip
    result = _outcome(host, patched, hints)
    return Result(True, status_code=result.status_code, reference=f"Noted on {row.get('number') or sys_id}") if (
        result.ok) else result  # fmt: skip


# ---------------------------------------------------------------------------- SIEM records
def _epoch(iso: str | None) -> float:
    try:
        return datetime.fromisoformat(str(iso)).timestamp()
    except ValueError:
        return time.time()


def siem_record(event: dict[str, Any]) -> dict[str, Any]:
    """A flat record (for Sentinel tables and Splunk searches); the full event goes in ``Details``."""
    alert, report = event.get("alert") or {}, event.get("report") or {}
    return {
        "TimeGenerated": event.get("occurred_at") or datetime.now(UTC).isoformat(),
        "EventType": event["type"],
        "EventId": event["id"],
        "Severity": alert.get("severity") or "",
        "Target": alert.get("target") or report.get("target") or "",
        "Headline": alert.get("headline") or (f"Report {report.get('id')}" if report else event.get("message", "")),
        "WorkspaceId": event["workspace"].get("id") or "",
        "WorkspaceName": event["workspace"].get("name") or "",
        "Url": alert.get("url") or report.get("url") or "",
        "Details": event,
    }


async def splunk(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    payload: dict[str, Any] = {
        "time": round(_epoch(event.get("occurred_at")), 3),
        "host": "argus",
        "source": "argus",
        "sourcetype": secrets.get("sourcetype") or "argus:event",
        "event": event,
    }
    if secrets.get("index"):
        payload["index"] = secrets["index"]
    reply = await transport.request(
        "POST", f"{secrets['url']}{SPLUNK_PATH}", body=_body(payload),
        headers={"Authorization": f"Splunk {secrets['token']}"}, read=True,
    )  # fmt: skip
    return _outcome(
        secrets["host"], reply, {401: "the HEC token is missing", 403: "the HEC token is invalid or disabled"}
    )


async def _azure_token(transport: Transport, secrets: dict[str, Any]) -> str | Result:
    fingerprint = hashlib.sha256(
        "|".join([secrets["authority"], secrets["tenant_id"], secrets["client_id"], secrets["client_secret"]]).encode()
    ).hexdigest()
    cached = transport.tokens.get(fingerprint)
    if cached and cached[1] > time.monotonic():
        return cached[0]
    form = urlencode({"client_id": secrets["client_id"], "client_secret": secrets["client_secret"],
                      "grant_type": "client_credentials", "scope": secrets["scope"]}).encode()  # fmt: skip
    reply = await transport.request(
        "POST", f"https://{secrets['authority']}/{quote(secrets['tenant_id'])}/oauth2/v2.0/token",
        body=form, content_type="application/x-www-form-urlencoded", read=True,
    )  # fmt: skip
    result = _outcome(secrets["authority"], reply, {401: "check the client ID and secret"})
    if not result.ok or not isinstance(reply, Reply):
        return Result(False, result.retryable, result.status_code, f"Microsoft sign-in failed: {result.error}",
                      result.retry_after)  # fmt: skip
    token = (reply.data or {}).get("access_token")
    if not token:
        return Result(False, True, reply.status, "Microsoft sign-in returned no access token")
    lifetime = float((reply.data or {}).get("expires_in") or 3600)
    transport.tokens[fingerprint] = (str(token), time.monotonic() + max(60.0, lifetime - TOKEN_MARGIN))
    return str(token)


async def sentinel(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    token = await _azure_token(transport, secrets)
    if isinstance(token, Result):
        return token
    url = (f"{secrets['url']}/dataCollectionRules/{quote(secrets['dcr_id'])}/streams/{quote(secrets['stream'])}"
           "?api-version=2023-01-01")  # fmt: skip
    reply = await transport.request(
        "POST", url, body=_body([siem_record(event)]), headers={"Authorization": f"Bearer {token}"}, read=True
    )
    if isinstance(reply, Reply) and reply.status == 401:  # token revoked or expired early: sign in again next time
        transport.tokens.clear()
        return Result(False, True, 401, f"{secrets['host']} rejected the access token; signing in again")
    return _outcome(secrets["host"], reply, {
        403: "the app registration needs the Monitoring Metrics Publisher role on the data collection rule",
        404: "the data collection rule or stream was not found",
    })  # fmt: skip


ELASTIC_SEVERITY = {"low": 21, "medium": 47, "high": 73, "critical": 99}  # Elastic's risk-score bands


def elastic_document(event: dict[str, Any]) -> dict[str, Any]:
    """The event in Elastic Common Schema terms, the full event under ``argus``."""
    record = siem_record(event)
    severity = str(record["Severity"] or "")
    doc: dict[str, Any] = {
        "@timestamp": record["TimeGenerated"],
        "message": record["Headline"],
        "event": {"kind": "alert" if event["type"] == "alert.raised" else "event", "id": event["id"],
                  "action": event["type"], "dataset": "argus.events", "module": "argus"},
        "observer": {"vendor": "Argus", "product": "Argus", "type": "osint"},
        "labels": {"workspace_id": record["WorkspaceId"], "workspace": record["WorkspaceName"]},
        "argus": event,
    }  # fmt: skip
    if severity:
        doc["event"]["severity"] = ELASTIC_SEVERITY.get(severity, 0)
        doc["log"] = {"level": severity}
    if record["Url"]:
        doc["url"] = {"full": record["Url"]}
    return doc


async def elastic(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    """1.246.0: one document per event, created with the event's id, so a retried delivery is never a duplicate."""
    doc_id = re.sub(r"[^A-Za-z0-9_.-]", "_", str(event["id"]))[:200]
    url = f"{secrets['url']}/{quote(secrets['index'])}/_create/{quote(doc_id)}"
    reply = await transport.request("PUT", url, body=_body(elastic_document(event)),
                                    headers={"Authorization": f"ApiKey {secrets['api_key']}"}, read=True)  # fmt: skip
    if isinstance(reply, Reply) and reply.status == 409:  # created by an earlier attempt whose answer was lost
        return Result(True, status_code=409, reference=f"{doc_id} (already indexed)")
    return _outcome(secrets["host"], reply, {
        401: "the API key is missing or invalid",
        403: f"the API key needs the create_doc privilege on {secrets['index']}",
        404: f"{secrets['index']} doesn't exist and can't be created automatically",
    })  # fmt: skip


# ---------------------------------------------------------------------------- MISP / OpenCTI (1.247.0)
# Threat-intelligence connections take no events; a delivery to one is only ever its connection test.
async def misp(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    if event["type"] != "notification.test":
        return Result(True, reference="Not used for events")
    reply = await transport.request("GET", f"{secrets['url']}/servers/getVersion", read=True,
                                    headers={"Authorization": secrets["api_key"], "Accept": "application/json"})  # fmt: skip
    result = _outcome(secrets["host"], reply, {401: "check the API key", 403: "check the API key"})
    if not result.ok or not isinstance(reply, Reply):
        return result
    version = _clean((reply.data or {}).get("version") or "", 20) if isinstance(reply.data, dict) else ""
    if not version:
        return Result(False, False, status_code=reply.status, error=f"{secrets['host']} didn't answer like MISP")
    return Result(True, status_code=reply.status, reference=f"Connected to MISP {version}")


async def opencti(transport: Transport, secrets: dict[str, Any], event: dict[str, Any]) -> Result:
    if event["type"] != "notification.test":
        return Result(True, reference="Not used for events")
    reply = await transport.request(
        "POST", f"{secrets['url']}/graphql", body=_body({"query": "query ArgusCheck { about { version } }"}),
        headers={"Authorization": f"Bearer {secrets['api_token']}", "Accept": "application/json"}, read=True,
    )  # fmt: skip
    result = _outcome(secrets["host"], reply, {401: "check the API token", 403: "check the API token"})
    if not result.ok or not isinstance(reply, Reply):
        return result
    data = reply.data if isinstance(reply.data, dict) else {}
    about = (data.get("data") or {}).get("about") if isinstance(data.get("data"), dict) else None
    version = _clean(about.get("version") or "", 20) if isinstance(about, dict) else ""
    if not version:
        errors = data.get("errors")
        hint = "check the API token" if errors else "didn't answer like OpenCTI"
        return Result(False, False, status_code=reply.status, error=f"{secrets['host']}: {hint}")
    return Result(True, status_code=reply.status, reference=f"Connected to OpenCTI {version}")


SENDERS = {"jira": jira, "servicenow": servicenow, "splunk": splunk, "sentinel": sentinel, "elastic": elastic,
           "misp": misp, "opencti": opencti}  # fmt: skip
