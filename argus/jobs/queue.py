"""The durable job queue (1.201.0): background work kept in the database, so it outlives the process that
asked for it and the process that runs it.

A worker *claims* a job with a lease (``lease_owner`` and ``lease_until``) and renews it while the job runs.
A job whose lease runs out (its worker crashed, or lost the database) is put back in the queue for another
worker, until it has been tried ``max_attempts`` times. A job that fails is retried after a delay that
doubles each time (with jitter), then marked ``dead`` for the owner to look at and retry.

Claiming is safe with many workers: on PostgreSQL the candidate rows are locked with ``FOR UPDATE SKIP
LOCKED``, so two workers never wait on or take the same job; on SQLite (one computer) the claim is a
compare-and-swap on the job's status. Among the jobs that are ready, a worker takes one from the workspace
with the fewest jobs running, so one busy workspace cannot hold up everyone else's work.
"""

from __future__ import annotations

import random
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError

from argus.observability import tracing
from argus.storage.db import Database, JobRow, JobWorkerRow

ACTIVE = ("queued", "running")
FINISHED = ("done", "failed", "dead", "cancelled")
RETRYABLE = ("failed", "dead", "cancelled")
CANDIDATES = 20  # ready jobs looked at per claim, for the fair share between workspaces
BACKOFF_BASE = 10.0  # seconds before the first retry; doubles each attempt
BACKOFF_MAX = 3600.0
KEEP_DONE = timedelta(days=7)
KEEP_FAILED = timedelta(days=30)
WORKER_LIVE = timedelta(minutes=2)  # a worker not seen for this long is shown as stopped
WORKER_FORGET = timedelta(days=1)
ERROR_LENGTH = 1000

_wakers: list[Callable[[], None]] = []  # workers in this process, told at once about new work


def _rows(result: Any) -> int:
    """Rows an UPDATE or DELETE changed."""
    return int(getattr(result, "rowcount", 0) or 0)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    """SQLite gives back naive datetimes; they were stored in UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def backoff(attempts: int, *, rng: Callable[[], float] | None = None) -> float:
    """Seconds to wait before trying again after ``attempts`` tries: 10, 20, 40... up to an hour, each
    between 75% and 125% of that so jobs that failed together are not all retried together."""
    base = min(BACKOFF_MAX, BACKOFF_BASE * (2 ** max(0, attempts - 1)))
    return base * (0.75 + 0.5 * (rng or random.random)())


def on_enqueue(waker: Callable[[], None]) -> None:
    _wakers.append(waker)


def off_enqueue(waker: Callable[[], None]) -> None:
    if waker in _wakers:
        _wakers.remove(waker)


@dataclass
class Job:
    """A claimed job, as its handler sees it."""

    id: str
    kind: str
    workspace_id: str
    payload: dict[str, Any]
    attempts: int
    max_attempts: int
    trace_parent: str | None = None  # 1.205.0: the trace of whoever queued it


def view(row: JobRow) -> dict[str, Any]:
    """A job for the API: what it is and where it has got to (never its payload, which may hold case data)."""

    def iso(value: datetime | None) -> str | None:
        value = _aware(value)
        return value.isoformat() if value else None

    return {"id": row.id, "kind": row.kind, "workspace_id": row.workspace_id, "status": row.status,
            "priority": row.priority, "attempts": row.attempts, "max_attempts": row.max_attempts,
            "run_after": iso(row.run_after), "worker": row.lease_owner, "cancel_requested": row.cancel_requested,
            "requested_by": row.requested_by, "created_at": iso(row.created_at), "started_at": iso(row.started_at),
            "finished_at": iso(row.finished_at), "last_error": row.last_error,
            "result": row.result if row.status == "done" else None}  # fmt: skip


class JobQueue:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------ asking for work
    async def enqueue(self, kind: str, payload: dict[str, Any] | None = None, *, workspace_id: str = "",
                      priority: int = 100, max_attempts: int = 5, delay: float = 0.0,
                      idempotency_key: str | None = None, requested_by: str = "",
                      now: datetime | None = None) -> dict[str, Any]:  # fmt: skip
        """Queue a job; returns it. With an ``idempotency_key`` already used, the job queued with it is returned
        instead and nothing new is queued, so a request sent twice (a retry, a double click) runs once."""
        now = now or _now()
        row = JobRow(id=f"job_{secrets.token_hex(12)}", kind=kind[:64], workspace_id=workspace_id[:32],
                     payload=payload or {}, status="queued", priority=priority, attempts=0,
                     max_attempts=max(1, max_attempts), run_after=now + timedelta(seconds=max(0.0, delay)),
                     cancel_requested=False, idempotency_key=idempotency_key[:128] if idempotency_key else None,
                     requested_by=requested_by[:128], created_at=now, last_error="",
                     trace_parent=tracing.carrier())  # fmt: skip
        try:
            async with self.db.session() as s, s.begin():
                s.add(row)
        except IntegrityError:
            if not idempotency_key:
                raise
            async with self.db.session() as s:
                existing = await s.scalar(select(JobRow).where(JobRow.idempotency_key == idempotency_key[:128]))
            if existing is None:
                raise
            return view(existing)
        for wake in _wakers:
            wake()
        await self.db.signals.publish("jobs", {"kind": kind})  # workers on the other servers too
        return view(row)

    async def get(self, job_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(JobRow, job_id)
            return view(row) if row else None

    async def active(self, kind: str, workspace_id: str = "") -> dict[str, Any] | None:
        """The queued or running job of this kind for this workspace, if there is one."""
        async with self.db.session() as s:
            q = (select(JobRow).where(JobRow.kind == kind, JobRow.workspace_id == workspace_id,
                                      JobRow.status.in_(ACTIVE)).order_by(JobRow.created_at).limit(1))  # fmt: skip
            row = await s.scalar(q)
            return view(row) if row else None

    async def by_key(self, idempotency_key: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.scalar(select(JobRow).where(JobRow.idempotency_key == idempotency_key[:128]))
            return view(row) if row else None

    async def active_keys(self, prefix: str) -> set[str]:
        """The idempotency keys starting with ``prefix`` of jobs waiting or running (e.g. the scans on workers)."""
        async with self.db.session() as s:
            keys = await s.scalars(select(JobRow.idempotency_key).where(
                JobRow.status.in_(ACTIVE), JobRow.idempotency_key.like(f"{prefix}%")))  # fmt: skip
            return {k for k in keys if k}

    # ------------------------------------------------------------------ taking work
    async def claim(self, worker_id: str, kinds: list[str], lease_seconds: float,
                    now: datetime | None = None) -> Job | None:  # fmt: skip
        """Take one ready job of these kinds, leased to ``worker_id``; None when there is none."""
        if not kinds:
            return None
        now = now or _now()
        async with self.db.session() as s, s.begin():
            q = (select(JobRow.id, JobRow.workspace_id, JobRow.priority, JobRow.run_after)
                 .where(JobRow.status == "queued", JobRow.run_after <= now, JobRow.kind.in_(kinds))
                 .order_by(JobRow.priority, JobRow.run_after, JobRow.created_at).limit(CANDIDATES))  # fmt: skip
            if self.db.dialect == "postgresql":
                q = q.with_for_update(skip_locked=True)
            candidates = (await s.execute(q)).all()
            if not candidates:
                return None
            spaces = {c.workspace_id for c in candidates}
            busy = dict((await s.execute(
                select(JobRow.workspace_id, func.count(JobRow.id))
                .where(JobRow.status == "running", JobRow.workspace_id.in_(spaces))
                .group_by(JobRow.workspace_id))).all())  # fmt: skip
            order = {c.id: n for n, c in enumerate(candidates)}  # priority, then age
            pick = min(candidates, key=lambda c: (c.priority, busy.get(c.workspace_id, 0), order[c.id]))
            done = await s.execute(
                update(JobRow)
                .where(JobRow.id == pick.id, JobRow.status == "queued")
                .values(
                    status="running",
                    lease_owner=worker_id[:128],
                    lease_until=now + timedelta(seconds=lease_seconds),
                    attempts=JobRow.attempts + 1,
                    started_at=now,
                    cancel_requested=False,
                )
                .execution_options(synchronize_session=False)
            )
            if _rows(done) != 1:  # another worker took it first (SQLite)
                return None
            row = await s.get(JobRow, pick.id, populate_existing=True)
            if row is None:
                return None
            return Job(id=row.id, kind=row.kind, workspace_id=row.workspace_id, payload=dict(row.payload or {}),
                       attempts=row.attempts, max_attempts=row.max_attempts,
                       trace_parent=row.trace_parent)  # fmt: skip

    def _mine(self, job_id: str, worker_id: str) -> Any:
        return and_(JobRow.id == job_id, JobRow.lease_owner == worker_id, JobRow.status == "running")

    async def heartbeat(self, job_id: str, worker_id: str, lease_seconds: float,
                        now: datetime | None = None) -> bool | None:  # fmt: skip
        """Renew the lease. Returns whether the job was asked to stop, or None when this worker no longer
        holds the job (its lease ran out and it was given to another worker): the worker must drop it."""
        now = now or _now()
        async with self.db.session() as s, s.begin():
            done = await s.execute(update(JobRow).where(self._mine(job_id, worker_id))
                                   .values(lease_until=now + timedelta(seconds=lease_seconds))
                                   .execution_options(synchronize_session=False))  # fmt: skip
            if _rows(done) != 1:
                return None
            return bool(await s.scalar(select(JobRow.cancel_requested).where(JobRow.id == job_id)))

    async def _finish(self, job_id: str, worker_id: str, **values: Any) -> bool:
        async with self.db.session() as s, s.begin():
            done = await s.execute(update(JobRow).where(self._mine(job_id, worker_id))
                                   .values(lease_owner=None, lease_until=None, **values)
                                   .execution_options(synchronize_session=False))  # fmt: skip
        ok = _rows(done) == 1
        if ok:
            await self._told(job_id, str(values.get("status", "")))
        return ok

    async def _told(self, job_id: str, status: str) -> None:
        """Signal a job's new status (1.204.0): whoever waits for it hears at once, and a job queued again
        wakes the workers on every server."""
        await self.db.signals.publish("job", {"id": job_id, "status": status})
        if status == "queued":
            await self.db.signals.publish("jobs", {})

    async def complete(self, job_id: str, worker_id: str, result: dict[str, Any] | None = None,
                       now: datetime | None = None) -> bool:  # fmt: skip
        return await self._finish(job_id, worker_id, status="done", result=result or {},
                                  finished_at=now or _now(), last_error="")  # fmt: skip

    async def fail(self, job_id: str, worker_id: str, error: str, *, retry: bool = True,
                   now: datetime | None = None) -> str | None:  # fmt: skip
        """Record a failed attempt: queued again after a back-off while attempts remain (and ``retry``), else
        ``dead`` (out of attempts) or ``failed`` (the handler said trying again cannot help). Returns the new
        status, or None when this worker no longer held the job."""
        now = now or _now()
        async with self.db.session() as s:
            row = await s.get(JobRow, job_id)
        if row is None:
            return None
        error = error[:ERROR_LENGTH]
        if retry and row.attempts < row.max_attempts:
            ok = await self._finish(job_id, worker_id, status="queued", last_error=error,
                                    run_after=now + timedelta(seconds=backoff(row.attempts)))  # fmt: skip
            return "queued" if ok else None
        status = "dead" if retry else "failed"
        ok = await self._finish(job_id, worker_id, status=status, last_error=error, finished_at=now)
        return status if ok else None

    async def stopped(self, job_id: str, worker_id: str, now: datetime | None = None) -> bool:
        """The job stopped because it was cancelled."""
        return await self._finish(job_id, worker_id, status="cancelled", finished_at=now or _now(),
                                  last_error="Cancelled")  # fmt: skip

    async def release(self, job_id: str, worker_id: str) -> bool:
        """Give a job back unfinished (the worker is shutting down): it runs again elsewhere, and this attempt
        does not count against it."""
        return await self._finish(job_id, worker_id, status="queued", attempts=JobRow.attempts - 1)

    async def recover_expired(self, now: datetime | None = None) -> int:
        """Put back the jobs whose worker stopped renewing its lease (it crashed or lost the database), or mark
        them dead once they have used every attempt. Safe to run on every worker at once."""
        now = now or _now()
        expired = and_(JobRow.status == "running", JobRow.lease_until < now)
        async with self.db.session() as s, s.begin():
            dead = await s.execute(
                update(JobRow)
                .where(expired, JobRow.attempts >= JobRow.max_attempts)
                .values(
                    status="dead",
                    lease_owner=None,
                    lease_until=None,
                    finished_at=now,
                    last_error="Its worker stopped answering on the last attempt",
                )
                .execution_options(synchronize_session=False)
            )
            back = await s.execute(
                update(JobRow)
                .where(expired)
                .values(
                    status="queued",
                    lease_owner=None,
                    lease_until=None,
                    run_after=now,
                    last_error="Its worker stopped answering: queued again",
                )
                .execution_options(synchronize_session=False)
            )
        if _rows(back):
            await self.db.signals.publish("jobs", {})
        return _rows(dead) + _rows(back)

    # ------------------------------------------------------------------ the owner's controls
    async def cancel(self, job_id: str, now: datetime | None = None) -> str | None:
        """A queued job is cancelled at once; a running one is asked to stop (its worker hears at once, or at its
        next heartbeat). Returns the job's status afterwards, or None for no such job."""
        async with self.db.session() as s, s.begin():
            row = await s.get(JobRow, job_id)
            if row is None:
                return None
            if row.status == "queued":
                row.status, row.finished_at, row.last_error = "cancelled", now or _now(), "Cancelled"
            elif row.status == "running":
                row.cancel_requested = True
            status = row.status
        if status == "running":
            await self.db.signals.publish("job.cancel", {"id": job_id})  # its worker stops it at once
        elif status == "cancelled":
            await self.db.signals.publish("job", {"id": job_id, "status": status})
        return status

    async def retry(self, job_id: str, now: datetime | None = None) -> bool | None:
        """Queue a failed, dead or cancelled job again, with its attempts reset. Returns whether it was queued
        again (False: it is waiting, running or done), or None for no such job."""
        async with self.db.session() as s, s.begin():
            done = await s.execute(
                update(JobRow)
                .where(JobRow.id == job_id, JobRow.status.in_(RETRYABLE))
                .values(
                    status="queued",
                    attempts=0,
                    run_after=now or _now(),
                    finished_at=None,
                    cancel_requested=False,
                    result=None,
                )
                .execution_options(synchronize_session=False)
            )
            if _rows(done) != 1:
                return False if await s.get(JobRow, job_id) else None
        for wake in _wakers:
            wake()
        await self._told(job_id, "queued")
        return True

    async def purge(self, now: datetime | None = None) -> int:
        """Forget finished jobs: done and cancelled after a week, failed and dead after a month."""
        now = now or _now()
        async with self.db.session() as s, s.begin():
            done = await s.execute(delete(JobRow).where(or_(
                and_(JobRow.status.in_(("done", "cancelled")), JobRow.finished_at < now - KEEP_DONE),
                and_(JobRow.status.in_(("failed", "dead")), JobRow.finished_at < now - KEEP_FAILED))))  # fmt: skip
            await s.execute(delete(JobWorkerRow).where(JobWorkerRow.seen_at < now - WORKER_FORGET))
            return _rows(done)

    # ------------------------------------------------------------------ workers
    async def worker_seen(self, worker_id: str, *, host: str, role: str, kinds: list[str], concurrency: int,
                          running: int, started_at: datetime, now: datetime | None = None) -> None:  # fmt: skip
        now = now or _now()
        async with self.db.session() as s, s.begin():
            row = await s.get(JobWorkerRow, worker_id)
            if row is None:
                s.add(JobWorkerRow(id=worker_id[:160], host=host[:128], role=role[:16], kinds=sorted(kinds),
                                   concurrency=concurrency, running=running, started_at=started_at,
                                   seen_at=now))  # fmt: skip
            else:
                row.kinds, row.concurrency, row.running, row.seen_at = sorted(kinds), concurrency, running, now

    async def worker_gone(self, worker_id: str) -> None:
        async with self.db.session() as s, s.begin():
            await s.execute(delete(JobWorkerRow).where(JobWorkerRow.id == worker_id))

    # ------------------------------------------------------------------ the owner console
    async def summary(self, now: datetime | None = None) -> dict[str, Any]:
        """How the queue is doing: jobs by status and kind, the oldest wait, the workers, recent failures."""
        now = now or _now()
        async with self.db.session() as s:
            counts = (await s.execute(select(JobRow.kind, JobRow.status, func.count(JobRow.id))
                                      .group_by(JobRow.kind, JobRow.status))).all()  # fmt: skip
            oldest = _aware(await s.scalar(select(func.min(JobRow.run_after))
                                           .where(JobRow.status == "queued", JobRow.run_after <= now)))  # fmt: skip
            failures = (await s.scalars(select(JobRow).where(JobRow.status.in_(("failed", "dead")))
                                        .order_by(JobRow.finished_at.desc()).limit(20))).all()  # fmt: skip
            running = (await s.scalars(select(JobRow).where(JobRow.status == "running")
                                       .order_by(JobRow.started_at).limit(50))).all()  # fmt: skip
            workers = (await s.scalars(select(JobWorkerRow).order_by(JobWorkerRow.started_at))).all()
        by_status = dict.fromkeys(("queued", "running", "done", "failed", "dead", "cancelled"), 0)
        kinds: dict[str, dict[str, int]] = {}
        for kind, status, n in counts:
            by_status[status] = by_status.get(status, 0) + n
            kinds.setdefault(kind, {})[status] = n
        live = [w for w in workers if (_aware(w.seen_at) or now) >= now - WORKER_LIVE]
        return {
            "counts": by_status,
            "kinds": [{"kind": k, **v} for k, v in sorted(kinds.items())],
            "oldest_wait_seconds": round((now - oldest).total_seconds()) if oldest else 0,
            "workers": [
                {
                    "id": w.id,
                    "host": w.host,
                    "role": w.role,
                    "kinds": w.kinds,
                    "concurrency": w.concurrency,
                    "running": w.running,
                    "started_at": (_aware(w.started_at) or now).isoformat(),
                    "seen_at": (_aware(w.seen_at) or now).isoformat(),
                    "live": w in live,
                }
                for w in workers
            ],
            "live_workers": len(live),
            "running": [view(r) for r in running],
            "failures": [view(r) for r in failures],
        }


def health(summary: dict[str, Any]) -> dict[str, str]:
    """The owner console's health line for background work."""
    counts, waiting = summary["counts"], summary["oldest_wait_seconds"]
    if counts["queued"] and waiting > 300 and not summary["live_workers"]:
        return {"name": "Background work", "status": "error",
                "detail": f"{counts['queued']} job(s) waiting and no worker is running",
                "fix": "Start a worker (argus --worker), or run this server with ARGUS_ROLE=all"}  # fmt: skip
    if counts["queued"] and waiting > 900:
        return {"name": "Background work", "status": "warn",
                "detail": f"{counts['queued']} job(s) waiting; the oldest for {waiting // 60} minutes",
                "fix": "Add workers, or raise ARGUS_WORKER_CONCURRENCY"}  # fmt: skip
    stuck = counts["dead"] + counts["failed"]
    if stuck:
        return {"name": "Background work", "status": "warn", "detail": f"{stuck} job(s) failed",
                "fix": "See Background work: retry them, or read why they failed"}  # fmt: skip
    workers = summary["live_workers"]
    return {"name": "Background work", "status": "ok",
            "detail": f"{workers} worker{'' if workers == 1 else 's'} running; {counts['queued']} job(s) waiting"}  # fmt: skip
