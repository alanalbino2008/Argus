"""Is this installation ready for Argus 2.0? (1.252.0)

``argus --check-upgrade`` (and ``GET /api/owner/console/upgrade-check`` for the owner) reads this installation's
settings and database and says, before anyone upgrades, what Argus 2.0.0 will change here and what to do first.
Run on 2.0 itself it confirms the same things: which of the four are on, workers, keys still on v1, migrations.

* **Defaults that change.** Four features that were previews in 1.2xx are on by default in 2.0: the knowledge
  graph, scans on workers, DNS history and the Argus Index. For each: whether it is on now, whether this
  installation set it explicitly, what turning it on does (disk, background work), and how to keep it off.
* **API v1.** v1 routes that v2 replaces announce their deprecation by default in 2.0 (``Deprecation``, and a
  ``Sunset`` a year later). The API keys that called them in the last 30 days are listed, so their owners can move.
* **Workers.** With scans on workers, a server running only the API (``ARGUS_ROLE=api``) needs ``argus --worker``
  processes; the check looks for workers that finished jobs recently.
* **The database.** Migrations not yet applied.

Nothing is changed by the check. Each item is ``action`` (do something, before or soon after upgrading),
``changes`` (2.0 behaves differently here; nothing to do unless you want the old behaviour) or ``ok``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from argus.storage.db import Database, EvidenceCaptureRow, InvestigationRow, JobWorkerRow

TARGET = "2.0.0"
V1_WINDOW = timedelta(days=30)
WORKER_WINDOW = timedelta(days=1)
Status = Literal["action", "changes", "ok"]

# The previews that 2.0 turns on: setting, environment variable, Helm value, and what turning it on means.
DEFAULTS_ON = (
    ("knowledge_graph", "ARGUS_KNOWLEDGE_GRAPH", "knowledgeGraph.enabled",
     "Every finished scan is added to its workspace's knowledge graph, so a value found in one case is found from "
     "another. Scans made before are added by a backfill (owner console → Knowledge graph, or "
     "argus --knowledge-backfill); rehearse it on a copy of production first."),
    ("scans_on_workers", "ARGUS_SCANS_ON_WORKERS", "workers.scans",
     "Scans run as queued jobs: a scan whose server restarts or fails carries on where it got to instead of "
     "failing. A single server runs its own worker; API-only servers need argus --worker processes."),
    ("dns_history", "ARGUS_DNS_HISTORY", "dnsHistory.enabled",
     "Every DNS answer scans and brand-watch triage see is kept, with when it was first and last seen "
     "(answers seen outside a scan for ARGUS_DNS_HISTORY_KEEP_DAYS). Nothing new is sent anywhere."),
    ("page_index", "ARGUS_PAGE_INDEX", "pageIndex.enabled",
     "The text of every captured page is indexed so evidence can be searched by word; captures made before are "
     "indexed in the background, 25 at a time."),
)  # fmt: skip


def _item(code: str, status: Status, title: str, detail: str, fix: str = "") -> dict[str, Any]:
    return {"code": code, "status": status, "title": title, "detail": detail, "fix": fix}


def _explicit(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    return value.strip().lower() if value is not None and value.strip() else None


async def _count(db: Database, stmt: Any) -> int:
    async with db.session() as s:
        return int(await s.scalar(stmt) or 0)


async def _defaults(settings: Any, db: Database, env: Mapping[str, str]) -> list[dict[str, Any]]:
    from argus.knowledge import backfill

    items = []
    for name, var, helm, what in DEFAULTS_ON:
        title = name.replace("_", " ").capitalize()
        on, chosen = bool(getattr(settings, name)), _explicit(env, var)
        if on:
            items.append(_item(name, "ok", f"{title}: already on", what))
            continue
        keep = f"To keep it off, set {var}=false (Helm: {helm}: false)."
        if chosen in ("false", "0", "no", "off"):
            detail = (f"{what} It is off because {var}={env[var]} is set, so it stays off after the upgrade. "
                      "(With Helm the chart sets it from its values: the 2.0 chart's default is on.)")  # fmt: skip
            items.append(_item(name, "changes", f"{title}: off by your setting", detail, keep))
            continue
        detail = f"{what} Off now; on from 2.0."
        if name == "knowledge_graph":
            counts = await backfill.status(db)
            detail += f" {counts['left']} of {counts['scans']} completed scans are not in the graph yet."
        elif name == "page_index":
            captures = await _count(db, select(func.count()).select_from(EvidenceCaptureRow))
            detail += f" {captures} existing capture(s) will be indexed."
        elif name == "dns_history":
            recent = await _count(db, select(func.count()).select_from(InvestigationRow)
                                  .where(InvestigationRow.created_at >= datetime.now(UTC) - timedelta(days=30)))  # fmt: skip
            detail += f" {recent} scan(s) in the last 30 days: the history grows with them."
        items.append(_item(name, "changes", f"{title}: turns on in 2.0", detail, keep))
    return items


async def _workers(settings: Any, db: Database, env: Mapping[str, str]) -> dict[str, Any]:
    will_run = settings.scans_on_workers or _explicit(env, "ARGUS_SCANS_ON_WORKERS") not in ("false", "0", "no", "off")
    if settings.role != "api" or not will_run:
        own = "This server runs its own worker" if settings.role in ("all", "worker") else "Scans stay in the server"
        return _item("workers", "ok", "Workers", f"{own} (ARGUS_ROLE={settings.role}).")
    since = datetime.now(UTC) - WORKER_WINDOW
    seen = await _count(db, select(func.count()).select_from(JobWorkerRow)
                        .where(JobWorkerRow.seen_at >= since, JobWorkerRow.role.in_(("worker", "all"))))  # fmt: skip
    if seen:
        return _item("workers", "ok", "Workers", f"{seen} worker(s) seen in the last day.")
    return _item("workers", "action", "Workers: none seen",
                 "This server only serves the API (ARGUS_ROLE=api) and no worker was seen in the last day. In "
                 "2.0 scans run on workers, so without one they would wait in the queue.",
                 "Run argus --worker processes (Helm: workers.enabled: true) before upgrading, or set "
                 "ARGUS_SCANS_ON_WORKERS=false.")  # fmt: skip


async def _api(keys: Any) -> dict[str, Any]:
    users = await keys.v1_users(datetime.now(UTC) - V1_WINDOW)
    if not users:
        return _item("api_v1", "ok", "API v1",
                     "No API key called a v1 route that v2 replaces in the last 30 days. In 2.0 those routes announce "
                     "their deprecation (Deprecation and Sunset headers); they keep working until the sunset date.")  # fmt: skip
    names = ", ".join(f"{u['name']} ({u['prefix']}…)" for u in users[:20]) + (" and more" if len(users) > 20 else "")
    item = _item("api_v1", "action", f"API v1: {len(users)} key(s) to move",
                 f"These keys called v1 routes that v2 replaces in the last 30 days: {names}. In 2.0 those answers "
                 "carry Deprecation and Sunset headers; the routes keep working until the sunset date.",
                 "Move them to /api/v2 (each answer's Link header names its successor), or set the dates "
                 "yourself with ARGUS_API_V1_DEPRECATED and ARGUS_API_V1_SUNSET.")  # fmt: skip
    item["keys"] = users
    return item


async def _database(db: Database) -> dict[str, Any]:
    from argus.storage.migrate import head_revision

    try:
        async with db.session() as s:
            current = (await s.execute(text("SELECT version_num FROM alembic_version"))).scalar_one_or_none()
    except DBAPIError:  # no table yet: never migrated
        current = None
    head = head_revision()
    if current == head:
        return _item("database", "ok", "Database", f"Schema at revision {head}, the latest of this version.")
    return _item("database", "action", "Database: migrations not applied",
                 f"Schema at revision {current or 'none'}; this version's latest is {head}.",
                 "Apply them first (argus --migrate, or the chart's migration Job): upgrade one version at a time "
                 "from a schema that is current.")  # fmt: skip


async def run(settings: Any, db: Database, keys: Any, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    from argus import __version__

    env = os.environ if env is None else env
    items = [await _database(db), *await _defaults(settings, db, env), await _workers(settings, db, env),
             await _api(keys)]  # fmt: skip
    order = {"action": 0, "changes": 1, "ok": 2}
    items.sort(key=lambda i: order[i["status"]])
    actions = sum(1 for i in items if i["status"] == "action")
    return {"version": __version__, "target": TARGET, "ready": actions == 0, "actions": actions,
            "changes": sum(1 for i in items if i["status"] == "changes"), "items": items,
            "checked_at": datetime.now(UTC).isoformat()}  # fmt: skip
