"""Daily source health: each source asked about a known public record, so one that stops working is noticed.

Several sources read web pages or answer through APIs whose shape can change: a store redesigns its page, a
register moves its search, a key expires. When that happens the source does not fail loudly: it finds nothing,
and "nothing found" looks like "nothing there" for every person searched until someone wonders why.

Once a day (``ARGUS_SOURCE_HEALTH_HOURS``, default 24; 0 turns it off) Argus asks each of these sources about a
public figure whose records are known to be there (an app developer who hosts a podcast, a prolific inventor, a
well-known political donor, a public developer's accounts), and records what it answered:

* **working**: it found the record (or, for a source that cannot be expected to, it answered without error);
* **quiet**: it answered but found nothing: the page or API has probably changed;
* **failing**: it raised an error, or every request failed (a refused key shows here);
* **off**: it is not set up on this server.

A source that is quiet or failing two days running is a problem in the owner console's health checks, so the
owner's alert email (when set up) says so, and says again when it works.

From 1.199.0 a source **failing** two checks running is also **paused**: scans skip it, with a warning saying so,
rather than spend each search's time and requests on a source that only errors. A paused source is checked again
every hour, not once a day, and is back in scans as soon as a check passes. A quiet source is not paused (it
answers, and may still find something for someone else). ``ARGUS_SOURCE_HEALTH_PAUSE=false`` turns pausing off. Only public figures' names, chosen here,
are sent: never anything a customer searched. Sources that charge per lookup (People Data Labs) are not checked.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.runctx import ModuleRunReport, current_run
from argus.modules.base import BaseModule
from argus.sdk.probe import Probe
from argus.security.secrets import redact

logger = logging.getLogger("argus.source_health")
STATE_KEY = "source_health"
LOCK = 0x5352_4348_4C54_4800  # "SRCHLTH": one replica checks at a time
POLL_SECONDS = 3600
FIRST_WAIT = 600  # let the server start (and settle) first
PROBLEM_AFTER = 2  # checks in a row that were not working before the owner is told
CHECK_TIMEOUT = 120.0
RECHECK_PAUSED = timedelta(hours=1)  # a paused source is checked this often, so it comes back soon

# The sources scans skip now: name → {"since", "detail"}. Set from the shared state by each replica's
# :class:`SourceHealth` (at start-up, after every check, and every poll), and cleared when the server stops.
_paused: dict[str, dict[str, str]] = {}


def paused() -> dict[str, dict[str, str]]:
    return dict(_paused)


def set_paused(sources: dict[str, dict[str, str]]) -> None:
    global _paused
    _paused = dict(sources)


def is_paused(entry: dict[str, Any]) -> bool:
    return entry.get("status") == "failing" and int(entry.get("streak") or 0) >= PROBLEM_AFTER


# Public figures whose records each source is known to hold. Never a customer's search.
PROBES: dict[str, Probe] = {
    "app_publishers": Probe(EntityType.PERSON, "Marco Arment", records="apps"),
    "podcasts": Probe(EntityType.PERSON, "Marco Arment", records="podcasts"),
    "political_donations": Probe(EntityType.PERSON, "John Armitage", records="donations"),
    "patents_trademarks": Probe(EntityType.PERSON, "Dean Kamen", records="patents"),
    "wikidata_accounts": Probe(EntityType.SOCIAL_PROFILE, "https://github.com/torvalds"),
    "code_hosts": Probe(EntityType.USERNAME, "sytses"),
    # who owns which aircraft changes: the register only has to be readable
    "aircraft_owners": Probe(EntityType.PERSON, "John Travolta", records="aircraft", expect="answers"),
}


def plugin_probes() -> dict[str, Probe]:
    """1.245.0: plugins whose manifest names a probe are checked daily like the built-in sources."""
    from argus.modules import ALL_MODULE_CLASSES

    return {c.name: c.manifest.probe for c in ALL_MODULE_CLASSES
            if c.origin.startswith("plugin:") and c.manifest is not None and c.manifest.probe is not None}  # fmt: skip


def _now() -> datetime:
    return datetime.now(UTC)


async def check_source(
    cls: type[BaseModule], probe: Probe, http: Any, timeout: float = CHECK_TIMEOUT
) -> dict[str, Any]:
    """Ask one source its probe: ``{status, detail, found, errors, seconds}``."""
    if not cls.is_configured():
        return {"status": "off", "detail": "Not set up on this server", "found": 0, "errors": [], "seconds": 0.0}
    module = cls()
    entity = Entity.create(probe.type, probe.value, depth=0)
    config = ScanConfig(target=probe.value, target_type=probe.type)
    report = ModuleRunReport(module=cls.name, entity=probe.value)
    found = 0
    started = time.monotonic()

    from argus.sdk.egress import guard_for

    guarded = guard_for(module, entity, http)

    async def consume() -> None:
        nonlocal found
        async for item in module.run(entity, guarded, config):
            found += isinstance(item, Entity)

    token = current_run.set(report)
    try:
        await asyncio.wait_for(consume(), timeout=timeout * cls.timeout_factor)
        raised = ""
    except TimeoutError:
        raised = f"took longer than {timeout * cls.timeout_factor:.0f} s"
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - recorded as the source's state, never raised
        raised = redact(f"{type(exc).__name__}: {exc}")[:300]
    finally:
        current_run.reset(token)
    if probe.records:
        found += len(entity.metadata.get(probe.records) or [])
    errors = ([raised] if raised else []) + report.errors[:3]
    seconds = round(time.monotonic() - started, 1)
    if raised or (report.source_errors and not found):  # a refusal (HTTP 403, 429) counts as answered, not ok
        status, detail = "failing", errors[0] if errors else "Every request failed"
    elif probe.expect == "finds" and not found:
        status = "quiet"
        detail = "Answered but found nothing it is known to have" + (f" ({errors[0]})" if errors else "")
    else:
        status = "working"
        detail = f"Found {found} for the test search" if found else "Answered"
        if errors:
            detail += f"; some requests failed ({errors[0]})"
    return {"status": status, "detail": detail[:400], "found": found, "errors": errors, "seconds": seconds}


@contextlib.asynccontextmanager
async def _client(settings: Any) -> AsyncIterator[HttpClient]:
    from argus.intel.account_watch import client

    async with client(settings, None) as http:
        yield http


class SourceHealth:
    """Runs the checks (one replica at a time), keeps what each source answered, and reports it."""

    def __init__(self, app: Any, probes: dict[str, Probe] | None = None):
        self.app = app
        self.probes = {**PROBES, **plugin_probes()} if probes is None else probes

    @property
    def settings(self) -> Any:
        return self.app.state.settings

    async def state(self) -> dict[str, Any]:
        return await self.app.state.app_state.get(STATE_KEY) or {}

    def _classes(self) -> dict[str, type[BaseModule]]:
        from argus.modules import ALL_MODULE_CLASSES

        return {c.name: c for c in ALL_MODULE_CLASSES if c.name in self.probes}

    async def due(self, now: datetime | None = None) -> bool:
        hours = int(self.settings.source_health_hours or 0)
        if hours <= 0:
            return False
        last = (await self.state()).get("last_run")
        return not last or (now or _now()) - datetime.fromisoformat(last) >= timedelta(hours=hours)

    async def run(self, now: datetime | None = None, http: Any = None, only: set[str] | None = None) -> dict[str, Any]:
        """Check every source now (or ``only`` these: the hourly re-check of paused ones); returns the new state."""
        now = now or _now()
        async with self.app.state.db.cluster_lock(LOCK):
            if http is None:
                async with _client(self.settings) as client:
                    results = await self._check_all(client, only)
            else:
                results = await self._check_all(http, only)
            state = await self.state()
            sources: dict[str, Any] = state.setdefault("sources", {})
            for name, result in results.items():
                before = sources.get(name) or {}
                entry = {**result, "checked_at": now.isoformat(), "probe": self.probes[name].value}
                if result["status"] in ("working", "off"):
                    entry["streak"] = 0
                    entry["last_ok_at"] = now.isoformat() if result["status"] == "working" else before.get("last_ok_at")
                else:
                    entry["streak"] = int(before.get("streak") or 0) + 1
                    entry["last_ok_at"] = before.get("last_ok_at")
                    entry["since"] = before.get("since") if before.get("streak") else now.isoformat()
                sources[name] = entry
            if only is None:
                for name in [n for n in sources if n not in results]:  # a source no longer checked
                    del sources[name]
                state["last_run"] = now.isoformat()
            await self.app.state.app_state.set(STATE_KEY, state)
        self._apply(state)
        return state

    def _apply(self, state: dict[str, Any]) -> None:
        """Pause in this replica's scans the sources failing two checks running (unless pausing is off)."""
        if not getattr(self.settings, "source_health_pause", True) or int(self.settings.source_health_hours or 0) <= 0:
            set_paused({})
            return
        set_paused({name: {"since": str(e.get("since") or ""), "detail": str(e.get("detail") or "")}
                    for name, e in (state.get("sources") or {}).items() if is_paused(e)})  # fmt: skip

    async def refresh(self) -> None:
        """Take up what the last check found (another replica may have run it)."""
        self._apply(await self.state())

    async def recheck_due(self, now: datetime | None = None) -> set[str]:
        """The paused sources whose last check is an hour old: checked again without waiting a day."""
        now = now or _now()
        sources = (await self.state()).get("sources") or {}
        return {n for n, e in sources.items() if is_paused(e) and n in self.probes
                and now - datetime.fromisoformat(str(e.get("checked_at"))) >= RECHECK_PAUSED}  # fmt: skip

    async def _check_all(self, http: Any, only: set[str] | None = None) -> dict[str, dict[str, Any]]:
        classes = self._classes()
        for source in classes.values():  # the sources' own request quotas
            for host, interval in source.rate_limits.items():
                if hasattr(http, "limiter"):
                    http.limiter.set_host_interval(host, interval)
        results = {}
        for name, probe in self.probes.items():
            cls = classes.get(name)
            if cls is None or (only is not None and name not in only):
                continue
            try:
                results[name] = await check_source(cls, probe, http)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one check failing never stops the others
                results[name] = {"status": "failing", "detail": redact(f"{type(exc).__name__}: {exc}")[:300],
                                 "found": 0, "errors": [], "seconds": 0.0}  # fmt: skip
        return results

    async def run_forever(self, poll_seconds: float = POLL_SECONDS) -> None:
        with contextlib.suppress(Exception):
            await self.refresh()  # sources paused before a restart stay paused
        await asyncio.sleep(FIRST_WAIT)
        while True:
            try:
                if await self.due():
                    await self.run()
                elif recheck := await self.recheck_due():
                    await self.run(only=recheck)
                else:
                    await self.refresh()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Source health check failed")
            await asyncio.sleep(poll_seconds)

    async def summary(self) -> dict[str, Any]:
        """For the owner console: every checked source, worst first."""
        state = await self.state()
        order = {"failing": 0, "quiet": 1, "working": 2, "off": 3}
        now_paused = paused()
        rows = [{"name": name, **entry, "paused": name in now_paused}
                for name, entry in (state.get("sources") or {}).items()]  # fmt: skip
        rows.sort(key=lambda r: (order.get(str(r.get("status")), 4), r["name"]))
        return {"last_run": state.get("last_run"), "every_hours": int(self.settings.source_health_hours or 0),
                "pausing": bool(getattr(self.settings, "source_health_pause", True)), "sources": rows}  # fmt: skip

    async def check(self) -> dict[str, str] | None:
        """The owner console's health check for the data sources, or None before the first run."""
        if int(self.settings.source_health_hours or 0) <= 0:
            return {"name": "Data sources", "status": "off", "detail": "Daily checks are off",
                    "fix": "Set ARGUS_SOURCE_HEALTH_HOURS (24 checks once a day)"}  # fmt: skip
        state = await self.state()
        sources = state.get("sources") or {}
        if not state.get("last_run"):
            return None
        problems = [(n, e) for n, e in sources.items() if int(e.get("streak") or 0) >= PROBLEM_AFTER]
        watch = [(n, e) for n, e in sources.items() if 0 < int(e.get("streak") or 0) < PROBLEM_AFTER]
        working = sum(1 for e in sources.values() if e.get("status") == "working")
        fix = ("Owner console → Data sources shows what each answered. Quiet usually means the site changed (update "
               "Argus); failing usually means a key to replace or a site that is down.")  # fmt: skip
        if problems:
            names = "; ".join(f"{n} ({e.get('status')} for {e.get('streak')} checks"
                              f"{', paused in scans' if n in paused() else ''}: {e.get('detail')})"
                              for n, e in problems)  # fmt: skip
            return {"name": "Data sources", "status": "error", "detail": names[:600], "fix": fix}
        if watch:
            names = ", ".join(f"{n} ({e.get('status')})" for n, e in watch)
            return {"name": "Data sources", "status": "warn",
                    "detail": f"Not working at the last check: {names}. Checked again tomorrow.", "fix": fix}  # fmt: skip
        return {"name": "Data sources", "status": "ok",
                "detail": f"{working} source{'s' if working != 1 else ''} answered their daily check", "fix": ""}  # fmt: skip
