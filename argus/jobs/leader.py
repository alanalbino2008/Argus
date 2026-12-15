"""One process at a time runs the scheduled background checks (1.203.0).

Every web server (and ``argus --scheduler`` process) used to run all the scheduled checks: monitors, reports,
alerts, retention, the source checks and the rest. They were written to be safe that way (each due item is
claimed once), but every replica still woke up for every one of them.

Now the processes that may run them elect a **leader** with a lease in the database: the leader renews it every
few seconds and runs the checks; the others stand by. If the leader stops renewing (it crashed or lost the
database) its lease runs out and a standby takes over within about half a minute. A leader that finds it has
lost the lease stops its checks at once, so two never run them together for long. On SQLite (one computer)
the one process is always the leader.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.exc import IntegrityError

from argus.storage.db import Database, LeaseRow

logger = logging.getLogger("argus.scheduler")

SCHEDULER = "scheduler"
TTL = 30.0  # seconds a lease lasts without renewal
RENEW = 10.0  # seconds between renewals (and, for a standby, between attempts to take over)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


class Leases:
    def __init__(self, db: Database):
        self.db = db

    async def acquire(self, name: str, holder: str, ttl: float = TTL, *, info: dict[str, Any] | None = None,
                      now: datetime | None = None) -> bool:  # fmt: skip
        """Take or renew the lease; False while another holder's lease is still running."""
        now = now or _now()
        until = now + timedelta(seconds=ttl)
        async with self.db.session() as s, s.begin():
            row = await s.get(LeaseRow, name)
            if row is None:
                s.add(LeaseRow(name=name, holder=holder[:160], until=until, acquired_at=now, info=info))
                try:
                    await s.flush()
                except IntegrityError:  # another process created it first
                    return False
                return True
            mine = row.holder == holder
            values: dict[str, Any] = {"holder": holder[:160], "until": until, "info": info}
            if not mine:
                values["acquired_at"] = now
            done = await s.execute(
                update(LeaseRow)
                .where(LeaseRow.name == name, or_(LeaseRow.holder == holder, LeaseRow.until < now))
                .values(**values)
                .execution_options(synchronize_session=False)
            )
            return int(getattr(done, "rowcount", 0) or 0) == 1

    async def release(self, name: str, holder: str) -> None:
        async with self.db.session() as s, s.begin():
            await s.execute(delete(LeaseRow).where(and_(LeaseRow.name == name, LeaseRow.holder == holder)))

    async def get(self, name: str, now: datetime | None = None) -> dict[str, Any] | None:
        """Who holds the lease, since when, and whether it is still running."""
        now = now or _now()
        async with self.db.session() as s:
            row = await s.scalar(select(LeaseRow).where(LeaseRow.name == name))
        if row is None:
            return None
        return {"holder": row.holder, "since": _aware(row.acquired_at).isoformat(),
                "until": _aware(row.until).isoformat(), "live": _aware(row.until) >= now,
                "info": row.info or {}}  # fmt: skip


@dataclass
class Loop:
    name: str
    start: Callable[[], Coroutine[Any, Any, Any]]


class Scheduler:
    """Runs ``loops`` while this process holds the scheduler lease."""

    def __init__(self, leases: Leases, holder: str, loops: list[Loop], *, role: str):
        self.leases, self.holder, self.loops, self.role = leases, holder, loops, role
        self.tasks: dict[str, asyncio.Task[Any]] = {}
        self.leader = False
        self.since: datetime | None = None

    def info(self) -> dict[str, Any]:
        return {"role": self.role, "loops": sorted(self.tasks)}

    async def tick(self) -> bool:
        """Take or renew the lease, and start or stop the loops to match. Returns whether this is the leader."""
        try:
            leader = await self.leases.acquire(SCHEDULER, self.holder, info={"role": self.role,
                                               "loops": sorted(loop.name for loop in self.loops)})  # fmt: skip
        except Exception:
            logger.exception("Could not renew the scheduler lease")
            leader = False  # without the database, assume another process may take over: stop
        if leader and not self.leader:
            self.leader, self.since = True, _now()
            logger.info("This process (%s) now runs the scheduled checks", self.holder)
            for loop in self.loops:
                self.tasks[loop.name] = asyncio.create_task(loop.start(), name=loop.name)
        elif not leader and self.leader:
            logger.warning("This process (%s) no longer holds the scheduler lease: stopping its checks", self.holder)
            await self._stop_loops()
        return self.leader

    async def _stop_loops(self) -> None:
        self.leader, self.since = False, None
        tasks, self.tasks = list(self.tasks.values()), {}
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def run_forever(self) -> None:
        while True:
            await asyncio.sleep(RENEW)
            await self.tick()

    async def stop(self) -> None:
        """Stop the loops and give up the lease, so a standby takes over at once rather than after it runs out."""
        was_leader = self.leader
        await self._stop_loops()
        if was_leader:
            with contextlib.suppress(Exception):
                await self.leases.release(SCHEDULER, self.holder)


async def status(app: Any) -> dict[str, Any]:
    """Who runs the scheduled checks now, for the owner console: this process, another one, or none."""
    background: Scheduler | None = getattr(app.state, "background", None)
    this = background.holder if background else None
    lease = await Leases(app.state.db).get(SCHEDULER)
    here = bool(background and background.leader)
    live = here or bool(lease and lease["live"])
    holder = this if here else (lease or {}).get("holder")
    loops = sorted(background.tasks) if here and background else list((lease or {}).get("info", {}).get("loops", []))
    return {"leader": here, "holder": holder if live else None, "since": (lease or {}).get("since") if live else None,
            "live": live, "loops": loops, "this": this, "standby": bool(background and not here)}  # fmt: skip
