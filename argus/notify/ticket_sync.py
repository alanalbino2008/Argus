"""Two-way tickets (1.246.0): a Jira issue or ServiceNow incident closed by the team resolves its Argus alert.

The other direction, an alert closed in Argus leaving a comment on its ticket, goes through the outbox like any
delivery (``integrations._jira_resolved``, ``_servicenow_resolved``).

Each run asks every ticketing channel that has **Sync status back** switched on for the Argus tickets closed in the
last week, in one paged query: Jira issues labelled ``argus`` in a *Done* status category, ServiceNow incidents
whose correlation id starts ``argus-`` in state Resolved or Closed. A ticket names its alert in its correlation
key (``argus-<alert id>``), so:

* only alerts **in the channel's own workspace** are touched: a ticket can't close another workspace's alert, even
  if someone copies a label;
* only **open or investigating** alerts are resolved, so re-reading the same ticket next run changes nothing, and a
  ticket resolves its alert **once**: an alert someone reopens afterwards stays open;
* nothing else is read from the ticket but its key, status and resolution name, and those are cleaned before they
  are written into the alert's activity.

Every resolution is audited (``alert.update`` by ``integration:<channel id>``).
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from argus.notify.channels import TICKETING
from argus.notify.integrations import _basic, _clean, _jira_search, _outcome
from argus.notify.transport import Reply, Result, Transport
from argus.security.auth import Principal, Role

logger = logging.getLogger("argus.notify.sync")

LOOKBACK = timedelta(days=7)
PAGE = 100
MAX_PAGES = 10
FIRST_WAIT = 90.0
_KEY = re.compile(r"^argus-([A-Za-z0-9_-]{1,60})$")
OPEN = ("open", "investigating")
SN_CLOSED = {"6": "Resolved", "7": "Closed"}


@dataclass(frozen=True)
class Closed:
    alert_id: str
    ticket: str  # "SEC-12", "INC0010001"
    how: str  # "Done", "Resolved (Solved Permanently)"


def alert_id(key: str) -> str | None:
    match = _KEY.match(key or "")
    if not match or key.startswith(("argus-severity-",)):
        return None
    return match.group(1)


def _name(value: Any) -> str:
    return str(value.get("name") or "") if isinstance(value, dict) else ""


async def closed_in_jira(transport: Transport, secrets: dict[str, Any], since: datetime) -> list[Closed] | Result:
    auth = _basic(secrets["email"], secrets["api_token"]) if secrets.get("email") else f"Bearer {secrets['api_token']}"
    headers = {"Authorization": auth, "Accept": "application/json"}
    jql = (f'labels = "argus" AND statusCategory = Done AND updated >= "{since.strftime("%Y/%m/%d %H:%M")}" '
           "ORDER BY updated DESC")  # fmt: skip
    found: list[Closed] = []
    token, start = "", 0
    for _ in range(MAX_PAGES):
        reply = await transport.request("GET", _jira_search(secrets, jql, "labels,status,resolution", PAGE, token, start),
                                        headers=headers, read=True)  # fmt: skip
        result = _outcome(secrets["host"], reply, {401: "check the email address and API token"})
        if not result.ok or not isinstance(reply, Reply):
            return result
        data = reply.data if isinstance(reply.data, dict) else {}
        issues = [i for i in data.get("issues") or [] if isinstance(i, dict)]
        for issue in issues:
            raw = issue.get("fields")
            fields: dict[str, Any] = raw if isinstance(raw, dict) else {}
            ids = {a for a in (alert_id(str(label)) for label in fields.get("labels") or []) if a}
            if len(ids) != 1:  # no Argus key, or several: not one alert's ticket
                continue
            status, resolution = _name(fields.get("status")), _name(fields.get("resolution"))
            how = _clean(status or "Done", 60) + (f" ({_clean(resolution, 60)})" if resolution else "")
            found.append(Closed(ids.pop(), _clean(issue.get("key") or "?", 32), how))
        token = str(data.get("nextPageToken") or "")
        start += len(issues)
        more = bool(token) if secrets.get("cloud") else start < int(data.get("total") or 0)
        if not issues or not more:
            break
    return found


async def closed_in_servicenow(transport: Transport, secrets: dict[str, Any], since: datetime) -> list[Closed] | Result:
    headers = {"Authorization": _basic(secrets["username"], secrets["password"]), "Accept": "application/json"}
    query = f"correlation_idSTARTSWITHargus-^stateIN6,7^sys_updated_on>={since.strftime('%Y-%m-%d %H:%M:%S')}"
    found: list[Closed] = []
    for page in range(MAX_PAGES):
        params = urlencode({"sysparm_query": query, "sysparm_fields": "number,correlation_id,state,close_code",
                            "sysparm_limit": PAGE, "sysparm_offset": page * PAGE})  # fmt: skip
        reply = await transport.request("GET", f"{secrets['url']}/api/now/table/incident?{params}", headers=headers,
                                        read=True)  # fmt: skip
        result = _outcome(secrets["host"], reply, {401: "check the user name and password"})
        if not result.ok or not isinstance(reply, Reply):
            return result
        rows = [r for r in ((reply.data or {}).get("result") or []) if isinstance(r, dict)]
        for row in rows:
            alert = alert_id(str(row.get("correlation_id") or ""))
            state = SN_CLOSED.get(str(row.get("state") or ""))
            if alert and state:
                code = _clean(row.get("close_code") or "", 60)
                found.append(
                    Closed(alert, _clean(row.get("number") or "?", 32), state + (f" ({code})" if code else ""))
                )
        if len(rows) < PAGE:
            break
    return found


READERS = {"jira": closed_in_jira, "servicenow": closed_in_servicenow}
LABELS = {"jira": "Jira", "servicenow": "ServiceNow"}


class TicketSync:
    def __init__(self, app: Any, transport: Transport | None = None):
        self.app = app
        self.transport = transport

    async def run(self, now: datetime | None = None) -> dict[str, Any]:
        """One pass over every channel with sync on: ``{channels, resolved, failed}``."""
        moment = now or datetime.now(UTC)
        transport = self.transport or Transport(self.app.state.settings)
        totals = {"channels": 0, "resolved": 0, "failed": 0}
        try:
            for channel, secrets in await self.app.state.notifications.sync_channels():
                totals["channels"] += 1
                try:
                    resolved = await self.sync_channel(transport, channel, secrets, moment - LOOKBACK)
                except Exception:  # one channel's bug must not stop the others
                    logger.exception("Ticket sync for channel %s failed", channel["id"])
                    resolved = None
                if resolved is None:
                    totals["failed"] += 1
                else:
                    totals["resolved"] += resolved
        finally:
            if self.transport is None:
                await transport.close()
        return totals

    async def sync_channel(self, transport: Transport, channel: dict[str, Any], secrets: dict[str, Any],
                           since: datetime) -> int | None:  # fmt: skip
        kind = channel["type"]
        if kind not in TICKETING or not secrets.get("url"):
            return None
        closed = await READERS[kind](transport, secrets, since)
        if isinstance(closed, Result):
            logger.warning("Ticket sync for channel %s: %s", channel["id"], closed.error)
            return None
        monitors, workspace = self.app.state.monitors, channel["workspace_id"]
        resolved = 0
        for item in closed:
            alert = await monitors.get_alert(item.alert_id, workspace_id=workspace)
            if alert is None or (alert.get("status") or "open") not in OPEN:
                continue
            by = f"{LABELS[kind]} {item.ticket}"
            if any(e.get("by") == by and e.get("event") == "status" for e in alert.get("activity") or []):
                continue  # this ticket closed it before and someone reopened it: their call stands
            updated = await monitors.update_alert(item.alert_id, workspace_id=workspace, by=by, status="resolved",
                                                  note=f"Ticket {item.ticket} closed: {item.how}")  # fmt: skip
            if updated is None:
                continue
            resolved += 1
            actor = Principal(key_id=f"integration:{channel['id']}", name=f"{LABELS[kind]}: {channel['name']}",
                              role=Role.ANALYST)  # fmt: skip
            await self.app.state.audit.record(
                actor, "alert.update", item.alert_id, workspace_id=workspace,
                details={"status": "resolved", "via": kind, "ticket": item.ticket, "how": item.how},
            )  # fmt: skip
        return resolved

    async def run_forever(self) -> None:
        await asyncio.sleep(FIRST_WAIT)
        while True:
            minutes = int(self.app.state.settings.ticket_sync_minutes or 0)
            if minutes > 0:
                try:
                    await self.run()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Ticket sync failed")
            await asyncio.sleep(max(1, minutes) * 60)
