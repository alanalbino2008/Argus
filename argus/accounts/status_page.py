"""The public status page (1.143.0): is Argus working, and what is the owner doing about it when it isn't.

* **Components**: the website and API, scans and monitoring, sign-in emails and payments (each shown only when
  this server uses it). Their state is checked live (the database answers, the scan scheduler runs) and
  overridden by the owner's open incidents.
* **Incidents** the owner posts from the owner console: a title, how bad (``minor``, ``major``, or planned
  ``maintenance``), the components affected, and updates as it goes (``investigating`` → ``identified`` →
  ``monitoring`` → ``resolved``). Open ones show on the status page and as a banner inside Argus; resolved ones
  stay listed for ``HISTORY_DAYS``.

It shows nothing internal: no versions, hosts or error messages. A status page on the same server can't say
the server is down; an external uptime monitor does that (see the deployment guide).
"""

from __future__ import annotations

import asyncio
import html
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import text

KEY = "status:incidents"
HISTORY_DAYS = 30
MAX_INCIDENTS = 100
CACHE_SECONDS = 15.0
IMPACTS = ("minor", "major", "maintenance")
STAGES = ("investigating", "identified", "monitoring", "resolved", "scheduled")
COMPONENTS = {
    "app": "Website and API",
    "scans": "Scans and monitoring",
    "email": "Sign-in emails",
    "payments": "Payments",
}
LEVEL = {"operational": 0, "maintenance": 1, "degraded": 2, "outage": 3}
SAYS = {"operational": "Working", "maintenance": "Maintenance", "degraded": "Degraded", "outage": "Outage"}
OVERALL = {"operational": "All systems working", "maintenance": "Planned maintenance in progress",
           "degraded": "Some things are slow or failing", "outage": "Argus is having an outage"}  # fmt: skip
_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def forget() -> None:
    _cache.clear()


# ---------------------------------------------------------------------------- incidents
async def incidents(state: Any) -> list[dict[str, Any]]:
    return list((await state.app_state.get(KEY) or {}).get("incidents", []))


async def _save(state: Any, items: list[dict[str, Any]]) -> None:
    cutoff = (_now() - timedelta(days=HISTORY_DAYS * 3)).isoformat()
    kept = [i for i in items if i["status"] != "resolved" or (i.get("resolved_at") or "") >= cutoff]
    await state.app_state.set(KEY, {"incidents": kept[-MAX_INCIDENTS:]})
    forget()


async def open_incident(state: Any, *, title: str, impact: str, components: list[str], message: str,
                        status: str = "investigating") -> dict[str, Any]:  # fmt: skip
    now = _now().isoformat()
    incident = {"id": f"inc_{secrets.token_hex(6)}", "title": title, "impact": impact,
                "components": [c for c in components if c in COMPONENTS], "status": status, "created_at": now,
                "resolved_at": None, "updates": [{"at": now, "status": status, "message": message}]}  # fmt: skip
    await _save(state, [*await incidents(state), incident])
    return incident


async def update_incident(state: Any, incident_id: str, *, status: str, message: str) -> dict[str, Any] | None:
    items = await incidents(state)
    found = next((i for i in items if i["id"] == incident_id), None)
    if found is None:
        return None
    now = _now().isoformat()
    found["status"] = status
    found["updates"].append({"at": now, "status": status, "message": message})
    found["resolved_at"] = now if status == "resolved" else None
    await _save(state, items)
    return found


async def delete_incident(state: Any, incident_id: str) -> bool:
    items = await incidents(state)
    kept = [i for i in items if i["id"] != incident_id]
    if len(kept) == len(items):
        return False
    await _save(state, kept)
    return True


# ---------------------------------------------------------------------------- live state
async def _database_ok(state: Any) -> bool:
    try:
        async with state.db.session() as s:
            await asyncio.wait_for(s.execute(text("SELECT 1")), timeout=3)
        return True
    except Exception:  # noqa: BLE001 - any failure means "not answering"
        return False


def _running(name: str) -> bool:
    return any(t.get_name() == name and not t.done() for t in asyncio.all_tasks())


async def components(state: Any) -> dict[str, str]:
    """Each component this server uses, and its state from the live checks alone."""
    s = state.settings
    db = await _database_ok(state)
    out = {"app": "operational" if db else "outage"}
    if s.monitors_enabled:
        out["scans"] = "outage" if not db else "operational" if _running("monitor-scheduler") else "degraded"
    if s.smtp_host:
        out["email"] = "operational"
    if s.hosted_plans and s.stripe_secret_key:
        out["payments"] = "operational"
    return out


def _impact_level(incident: dict[str, Any]) -> str:
    if incident["impact"] == "maintenance":
        return "maintenance" if incident["status"] != "scheduled" else "operational"
    return "outage" if incident["impact"] == "major" else "degraded"


async def snapshot(state: Any) -> dict[str, Any]:
    """What the status page shows (cached for a few seconds: it's public)."""
    cached = _cache.get("v")
    if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    live = await components(state)
    items = await incidents(state)
    active = [i for i in items if i["status"] != "resolved"]
    for incident in active:
        level = _impact_level(incident)
        for comp in incident["components"] or list(live):
            if comp in live and LEVEL[level] > LEVEL[live[comp]]:
                live[comp] = level
    worst = max(live.values(), key=lambda v: LEVEL[v]) if live else "operational"
    since = (_now() - timedelta(days=HISTORY_DAYS)).isoformat()
    result = {
        "status": worst,
        "summary": OVERALL[worst],
        "components": [{"id": c, "name": COMPONENTS[c], "status": v} for c, v in live.items()],
        "active": sorted(active, key=lambda i: i["created_at"], reverse=True),
        "recent": sorted(
            [i for i in items if i["status"] == "resolved" and (i.get("resolved_at") or "") >= since],
            key=lambda i: i["resolved_at"] or "",
            reverse=True,
        ),
        "checked_at": _now().isoformat(),
    }
    _cache["v"] = (time.monotonic(), result)
    return result


# ---------------------------------------------------------------------------- the page
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Argus status</title><style>
:root{{--bg:#fff;--text:#111827;--muted:#4b5563;--line:#e5e7eb;--ok:#047857;--warn:#b45309;--bad:#b91c1c;--info:#1d4ed8}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0b1220;--text:#e5e7eb;--muted:#9ca3af;--line:#1f2937;--ok:#34d399;--warn:#fbbf24;--bad:#f87171;--info:#93c5fd}}}}
body{{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
main{{max-width:760px;margin:0 auto;padding:32px 16px 64px}} a{{color:var(--info)}}
h1{{font-size:28px;margin:8px 0 16px}} h2{{font-size:20px;margin:32px 0 8px}} h3{{font-size:17px;margin:0 0 4px}}
.banner{{border:1px solid var(--line);border-left:6px solid var(--c);border-radius:10px;padding:14px 16px;font-weight:600}}
ul.components{{list-style:none;padding:0;margin:0;border:1px solid var(--line);border-radius:10px}}
ul.components li{{display:flex;justify-content:space-between;gap:12px;padding:12px 16px;border-top:1px solid var(--line)}}
ul.components li:first-child{{border-top:0}} .state{{color:var(--c);font-weight:600}}
.incident{{border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}}
.incident ol{{list-style:none;padding:0;margin:8px 0 0}} .incident li{{margin:6px 0}}
.muted{{color:var(--muted);font-size:14px}} footer{{color:var(--muted);font-size:13px;margin-top:40px}}
</style></head><body><main>
<p class="muted"><a href="/">Argus</a></p>
<h1>Status</h1>
<p class="banner" style="--c:{colour}" role="status">{summary}</p>
<h2>Components</h2>
<ul class="components">{components}</ul>
{active}
<h2>Past {days} days</h2>
{recent}
<footer>Checked {checked}. Reload the page for the latest. {contact}</footer>
</main></body></html>"""
COLOUR = {"operational": "var(--ok)", "maintenance": "var(--info)", "degraded": "var(--warn)", "outage": "var(--bad)"}


def _when(iso: str) -> str:
    return datetime.fromisoformat(iso).strftime("%d %b %Y, %H:%M UTC")


def _incident(i: dict[str, Any]) -> str:
    affected = ", ".join(COMPONENTS[c] for c in i["components"] if c in COMPONENTS) or "Everything"
    updates = "".join(
        f'<li><b>{html.escape(u["status"].capitalize())}</b> · <span class="muted">{_when(u["at"])}</span><br>'
        f"{html.escape(u['message'])}</li>"
        for u in reversed(i["updates"])
    )
    kind = "Planned maintenance" if i["impact"] == "maintenance" else f"{i['impact'].capitalize()} incident"
    return (f'<article class="incident"><h3>{html.escape(i["title"])}</h3>'
            f'<p class="muted">{kind} · Affects: {html.escape(affected)}</p><ol>{updates}</ol></article>')  # fmt: skip


def render(snap: dict[str, Any], contact: str = "") -> str:
    comps = "".join(f'<li><span>{html.escape(c["name"])}</span><span class="state" style="--c:{COLOUR[c["status"]]}">'
                    f'{SAYS[c["status"]]}</span></li>' for c in snap["components"])  # fmt: skip
    active = ("<h2>Now</h2>" + "".join(_incident(i) for i in snap["active"])) if snap["active"] else ""
    recent = "".join(_incident(i) for i in snap["recent"]) or '<p class="muted">No incidents.</p>'
    return PAGE.format(colour=COLOUR[snap["status"]], summary=html.escape(snap["summary"]), components=comps,
                       active=active, recent=recent, days=HISTORY_DAYS, checked=_when(snap["checked_at"]),
                       contact=f"Problems? Write to {html.escape(contact)}." if contact else "")  # fmt: skip


__all__ = ["COMPONENTS", "IMPACTS", "STAGES", "delete_incident", "forget", "incidents", "open_incident", "render",
           "snapshot", "update_incident"]  # fmt: skip
