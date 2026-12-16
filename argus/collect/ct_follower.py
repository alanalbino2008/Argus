"""The Certificate Transparency follower (1.214.0): every new certificate, matched against every brand watch.

It runs as one of the scheduled loops (on the process holding the scheduler lease). Each pass:

1. refreshes the list of logs once a day (Chrome's list; the snapshot shipped with Argus when it can't);
2. for each log, reads the tree size and every entry since the last position, 256 or so at a time;
3. matches each certificate's names against every brand watch, with the same rules brand watch uses on
   crt.sh's answers (:func:`argus.intel.brand_watch.classify`), and saves what matched with the position,
   in one transaction.

A brand watch run then takes what was found since its last run. When crt.sh fails, the run is still complete
if the follower has read every log that matters up to now (:func:`covered`): browsers only trust a certificate
logged by at least two log operators, so every such certificate is in the logs of every operator but one.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp

from argus import __version__
from argus.collect import ct
from argus.collect.ct import CtError, Entry, LogInfo, RateLimited
from argus.core.settings import Settings
from argus.intel.brand_watch import MIN_KEYWORD, candidate_map, classify, own_domains
from argus.intel.lookalikes import registrable, split_domain
from argus.observability import metrics
from argus.storage.ct_repo import DROPPED, UNSTARTED, CtRepository, Hit

logger = logging.getLogger("argus.ct")
BATCH = 256  # entries asked for at once (RFC 6962 logs often send fewer)
PARALLEL = 8  # logs read at the same time
PASS_SECONDS = 50.0  # one pass stops reading after this long, so new watches and the list are picked up
POLL_SECONDS = 30.0  # rest between passes once every log is read to its end
LIST_EVERY = timedelta(days=1)
KEEP_HITS = timedelta(days=30)
WAIT_AFTER_429 = timedelta(minutes=5)  # when the log gives no Retry-After
BACKOFF_MAX = timedelta(hours=1)
NEW_LOG_LIMIT = 1_000_000  # a log first seen with more entries than this starts at its end, not its start
SLACK = timedelta(minutes=10)  # how far behind "now" the follower may be and still count as current


# ----------------------------------------------------------------------------- matching
@dataclass(frozen=True)
class Rule:
    watch_id: str
    workspace_id: str
    brand: str
    own: frozenset[str]
    candidates: dict[str, Any]
    keyword: bool  # long enough to look for inside other names (as crt.sh's keyword search does)


class Matcher:
    """Which brand watches a host name concerns, for every watch at once."""

    def __init__(self, watches: list[dict[str, Any]]):
        self.rules: list[Rule] = []
        self.by_candidate: dict[str, list[Rule]] = {}
        self.by_label: dict[str, list[Rule]] = {}
        for watch in watches:
            try:
                brand = split_domain(registrable(watch["domain"]))[0]
            except ValueError:
                continue
            rule = Rule(watch["id"], watch["workspace_id"], brand,
                        frozenset(own_domains(watch["domain"], watch.get("allow") or [])),
                        candidate_map(watch["domain"]), len(brand) >= MIN_KEYWORD)  # fmt: skip
            self.rules.append(rule)
            for name in rule.candidates:
                self.by_candidate.setdefault(name, []).append(rule)
            self.by_label.setdefault(brand, []).append(rule)
        keywords = sorted({r.brand for r in self.rules if r.keyword}, key=len, reverse=True)
        self.keywords = re.compile("|".join(map(re.escape, keywords))) if keywords else None
        self.keyword_rules = [r for r in self.rules if r.keyword]

    def match(self, raw: str) -> list[Rule]:
        name = raw.strip().lower().lstrip("*.").rstrip(".")
        if not name or "." not in name:
            return []
        found: dict[str, Rule] = {}
        try:
            reg = registrable(name)
        except ValueError:
            return []
        for rule in self.by_candidate.get(reg, ()):
            found[rule.watch_id] = rule
        for rule in self.by_label.get(reg.split(".", 1)[0], ()):  # the brand under another suffix
            found[rule.watch_id] = rule
        if self.keywords is not None and self.keywords.search(name):
            for rule in self.keyword_rules:
                if rule.brand in name:
                    found[rule.watch_id] = rule
        return [r for r in found.values() if classify(name, r.brand, set(r.own), r.candidates) is not None]

    def hits(self, log_id: str, entries: list[Entry]) -> list[Hit]:
        out: dict[tuple[str, str, str], Hit] = {}
        for entry in entries:
            cert = entry.cert
            if cert is None:
                continue
            logged = datetime.fromtimestamp(entry.timestamp / 1000, UTC)
            for name in cert.names:
                for rule in self.match(name):
                    clean = name.lstrip("*.")
                    out.setdefault((rule.watch_id, clean, cert.key),
                                   Hit(rule.watch_id, rule.workspace_id, clean[:253], cert.key, cert.issuer,
                                       cert.not_before, log_id, entry.index, logged))  # fmt: skip
        return list(out.values())


# ----------------------------------------------------------------------------- coverage
def covered(logs: list[dict[str, Any]], since: datetime, until: datetime) -> tuple[bool, str]:
    """Has every certificate logged between ``since`` and ``until`` been read?

    True when, for every log operator but one, each of its logs that can take certificates issued now was
    read from before ``since`` and up to ``until`` (a trusted certificate is logged by two operators at least).
    A log left out with ``ct_logs`` counts as not read."""
    operators: dict[str, bool] = {}
    for log in logs:
        if log["state"] == DROPPED:
            continue
        ok = (log["followed"] and log["position"] != UNSTARTED and log["reached_at"] is not None and log["reached_at"] >= until
              and (log["covers_from"] is None or log["covers_from"] <= since))  # fmt: skip
        operators[log["operator"]] = operators.get(log["operator"], True) and ok
    behind = sorted(op for op, ok in operators.items() if not ok)
    if len(operators) < 2:
        return False, "fewer than two log operators are followed"
    if len(behind) > 1:
        return False, "not every log has been read up to now: " + ", ".join(behind)
    return True, ""


def lag_seconds(log: dict[str, Any], now: datetime) -> float | None:
    reached = log.get("reached_at")
    return max((now - reached).total_seconds(), 0.0) if reached else None


# ----------------------------------------------------------------------------- the follower
def _wait(exc: RateLimited) -> timedelta:
    """As long as the log asked (within reason), or five minutes when it did not say."""
    if exc.wait is None:
        return WAIT_AFTER_429
    return min(max(timedelta(seconds=exc.wait), timedelta(seconds=30)), BACKOFF_MAX)


class CtFollower:
    def __init__(self, repo: CtRepository, settings: Settings, *, http_factory: Callable[[], Any] | None = None,
                 log_list: Callable[[], Any] | None = None, clock: Callable[[], datetime] | None = None):  # fmt: skip
        self.repo = repo
        self.settings = settings
        self.http_factory = http_factory or self._client
        self.log_list = log_list or self._fetch_log_list
        self.clock = clock or (lambda: datetime.now(UTC))
        self.listed_at: datetime | None = None
        self.list_source = ""
        self.write_lock = asyncio.Lock()  # findings are committed one writer at a time, in id order

    @asynccontextmanager
    async def _client(self) -> Any:
        agent = f"Argus-OSINT/{__version__} CT follower (+https://github.com/alanalbino2008/Argus)"
        contact = (self.settings.ct_contact or "").strip()
        if contact:
            agent += f" {contact}"
        async with aiohttp.ClientSession(headers={"User-Agent": agent}, trust_env=True,
                                         timeout=aiohttp.ClientTimeout(total=60)) as session:  # fmt: skip
            yield session

    async def _fetch_log_list(self) -> tuple[dict[str, Any], str]:
        url = (self.settings.ct_log_list_url or "").strip()
        if url:
            try:
                async with self.http_factory() as http, http.get(url) as resp:
                    if resp.status == 200:
                        document = await resp.json(content_type=None)
                        if isinstance(document, dict) and document.get("operators"):
                            return document, "live"
                    logger.warning("The CT log list answered %s: using the list Argus ships with", resp.status)
            except (TimeoutError, aiohttp.ClientError, OSError, ValueError) as exc:
                logger.warning("The CT log list could not be read (%s): using the list Argus ships with",
                               type(exc).__name__)  # fmt: skip
        return ct.bundled_log_list(), "bundled"

    async def refresh(self, force: bool = False) -> dict[str, int] | None:
        now = self.clock()
        if not force and self.listed_at is not None and now - self.listed_at < LIST_EVERY:
            return None
        document, source = await self.log_list()
        listed = ct.parse_log_list(document)
        active = ct.followed(listed, now)
        wanted = {log.id for log in ct.followed(listed, now, self.settings.ct_logs)}
        outcome = await self.repo.sync_logs(active, wanted, now)
        self.listed_at, self.list_source = now, source
        logger.info("CT log list (%s): %s of %s logs read, %s new", source, outcome["followed"], outcome["active"],
                    outcome["added"])  # fmt: skip
        return outcome

    async def tick(self, budget: float = PASS_SECONDS) -> dict[str, Any]:
        """One pass over every followed log. Returns how much was read and whether every log is at its end."""
        await self.refresh()
        now = self.clock()
        matcher = Matcher(await self.repo.watches(now))
        logs = [log for log in await self.repo.logs() if log["followed"]
                and (log["wait_until"] is None or log["wait_until"] <= now)]  # fmt: skip
        deadline = time.monotonic() + budget
        gate = asyncio.Semaphore(PARALLEL)
        results: list[dict[str, Any]] = []
        async with self.http_factory() as http:

            async def one(log: dict[str, Any]) -> None:
                async with gate:
                    results.append(await self.follow(http, log, matcher, deadline))

            await asyncio.gather(*(one(log) for log in logs))
        await self.repo.prune(now - KEEP_HITS)
        done = all(r["caught_up"] for r in results)
        return {"logs": len(results), "read": sum(r["read"] for r in results),
                "hits": sum(r["hits"] for r in results), "caught_up": done,
                "failed": [r["log"] for r in results if r.get("error")]}  # fmt: skip

    async def follow(self, http: Any, log: dict[str, Any], matcher: Matcher, deadline: float) -> dict[str, Any]:
        info = LogInfo(log["id"], log["name"], log["operator"], log["kind"], log["url"], log["state"], None,
                       log["interval_end"], 0)  # fmt: skip
        outcome: dict[str, Any] = {"log": log["name"], "read": 0, "hits": 0, "caught_up": False}
        try:
            polled = self.clock()
            size = await ct.tree_size(http, info)
            if log["position"] == UNSTARTED or (log["position"] == 0 and not log["entries_read"]
                                                 and size > NEW_LOG_LIMIT):  # fmt: skip
                # where it is now: when the follower starts, or a log already this large when first seen
                await self.repo.started(log["id"], size, polled)
                outcome["caught_up"] = True
                return outcome
            position = log["position"]
            if size < position:
                raise CtError(f"the log shrank from {position} to {size} entries")
            while position < size and time.monotonic() < deadline:
                entries = await ct.read_entries(http, info, position, size, BATCH)
                if not entries:
                    raise CtError(f"no entries at {position}")
                found = matcher.hits(log["id"], entries)
                position = entries[-1].index + 1
                async with self.write_lock:
                    saved = await self.repo.advance(log["id"], position=position, tree_size=size, read=len(entries),
                                                    hits=found, now=self.clock(),
                                                    reached_at=polled if position >= size else None)  # fmt: skip
                outcome["read"] += len(entries)
                outcome["hits"] += saved
                metrics.CT_ENTRIES.labels(log["operator"]).inc(len(entries))
                if saved:
                    metrics.CT_HITS.inc(saved)
            if position >= size:
                if outcome["read"] == 0:  # nothing new: still read to the end as of this look
                    async with self.write_lock:
                        await self.repo.advance(log["id"], position=position, tree_size=size, read=0, hits=(),
                                                now=self.clock(), reached_at=polled)  # fmt: skip
                outcome["caught_up"] = True
            lag = (self.clock() - polled).total_seconds() if outcome["caught_up"] else None
            if lag is not None:
                metrics.CT_LAG.labels(log["operator"], log["name"]).set(lag)
        except RateLimited as exc:
            outcome["error"] = str(exc)
            await self.repo.failed(log["id"], f"Rate limited: {exc}", self.clock(),
                                   self.clock() + _wait(exc))  # fmt: skip
            metrics.CT_ERRORS.labels(log["operator"]).inc()
        except (CtError, aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
            outcome["error"] = str(exc)
            backoff = min(timedelta(seconds=30 * 2 ** min(log["errors"], 7)), BACKOFF_MAX)
            await self.repo.failed(log["id"], str(exc) or type(exc).__name__, self.clock(), self.clock() + backoff)
            metrics.CT_ERRORS.labels(log["operator"]).inc()
            logger.warning("CT log %s: %s", log["name"], exc)
        return outcome

    async def run_forever(self) -> None:
        while True:
            try:
                outcome = await self.tick()
                rest = 1.0 if not outcome["caught_up"] and not outcome["failed"] else POLL_SECONDS
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("CT follower pass failed")
                rest = POLL_SECONDS
            await asyncio.sleep(rest)

    async def status(self) -> dict[str, Any]:
        """For the owner: each log, how far it is read, and whether the follower is current."""
        now = self.clock()
        logs = await self.repo.logs()
        ok, why = covered(logs, now, now - SLACK)
        shown = []
        for log in logs:
            if log["state"] == DROPPED:
                continue
            view = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in log.items()}
            view["behind"] = max(log["tree_size"] - log["position"], 0) if log["position"] >= 0 else None
            view["lag_seconds"] = lag_seconds(log, now)
            shown.append(view)
        refreshed = self.listed_at.isoformat() if self.listed_at else None
        return {"enabled": True, "current": ok, "why": why,
                "list": {"source": self.list_source, "refreshed_at": refreshed}, "logs": shown}  # fmt: skip


def health(status: dict[str, Any]) -> dict[str, str]:
    """The owner overview's line for the follower."""
    logs = [log for log in status["logs"] if log["followed"]]
    failing = [log for log in logs if log["errors"]]
    if not logs:
        return {"name": "Certificate Transparency", "status": "warn", "detail": "No log read yet",
                "fix": "The scheduler process reads them: check it is running"}  # fmt: skip
    if status["current"]:
        detail = f"{len(logs)} logs read up to now"
        if failing:
            detail += f"; {len(failing)} failing, covered by the other operators' logs"
        return {"name": "Certificate Transparency", "status": "ok", "detail": detail}
    return {"name": "Certificate Transparency", "status": "warn",
            "detail": f"Behind: {status['why']}" + (f" ({len(failing)} log(s) failing)" if failing else ""),
            "fix": "Brand watch falls back to crt.sh meanwhile. Check the logs' errors under the follower's "
                   "status, and that this server can reach them"}  # fmt: skip
