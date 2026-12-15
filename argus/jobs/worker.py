"""The worker: takes jobs from the durable queue and runs them (1.201.0).

Handlers are registered by kind with :func:`job`. A worker runs up to ``concurrency`` jobs at once, renews
each job's lease while it runs, stops a job its owner cancelled, and gives back unfinished jobs when it is
shut down, so another worker picks them up. Every worker also puts back jobs whose worker vanished.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from argus.jobs.queue import Job, JobQueue, off_enqueue, on_enqueue
from argus.observability import tracing
from argus.security import vault

logger = logging.getLogger("argus.jobs")

POLL_MIN, POLL_MAX = 0.5, 5.0  # seconds between looks at an empty queue, growing while it stays empty
RECOVER_EVERY = 30.0
SEEN_EVERY = 30.0
PURGE_EVERY = 3600.0
GRACE = 10.0  # seconds a job asked to stop (or whose lease was lost) has to do so cleanly


class PermanentError(Exception):
    """Raised by a handler when trying the job again cannot help (bad input, something deleted)."""


class Released(Exception):
    """Raised by a handler that stopped because its worker is leaving: the job goes back to the queue, and this
    attempt does not count."""


@dataclass
class Context:
    """What a handler gets: the job, the server's state, and whether it has been asked to stop."""

    job: Job
    app: Any
    stop: asyncio.Event  # the owner asked for it to stop
    leaving: asyncio.Event = field(default_factory=asyncio.Event)  # the worker is shutting down


Handler = Callable[[Context], Coroutine[Any, Any, dict[str, Any] | None]]


@dataclass
class Kind:
    name: str
    run: Handler
    timeout: float
    max_attempts: int
    priority: int


KINDS: dict[str, Kind] = {}


def job(name: str, *, timeout: float = 600.0, max_attempts: int = 5,
        priority: int = 100) -> Callable[[Handler], Handler]:  # fmt: skip
    """Register a handler for jobs of kind ``name``."""

    def register(fn: Handler) -> Handler:
        KINDS[name] = Kind(name, fn, timeout, max_attempts, priority)
        return fn

    return register


def defaults(name: str) -> dict[str, int]:
    """The attempts and priority a job of this kind is queued with."""
    kind = KINDS.get(name)
    return {"max_attempts": kind.max_attempts, "priority": kind.priority} if kind else {}


def worker_name(instance_id: str) -> str:
    return f"{instance_id}:{os.getpid()}"


class Worker:
    def __init__(self, queue: JobQueue, app: Any, *, instance_id: str, role: str, concurrency: int,
                 lease_seconds: float = 60.0, kinds: list[str] | None = None):  # fmt: skip
        self.queue, self.app = queue, app
        self.id = worker_name(instance_id)
        self.role, self.concurrency, self.lease = role, max(1, concurrency), lease_seconds
        self.kinds = kinds
        self.running: dict[str, asyncio.Task[None]] = {}
        self._stops: dict[str, asyncio.Event] = {}
        self._works: dict[str, asyncio.Task[Any]] = {}  # the handlers' own tasks, cancelled on shutdown
        self._leavings: dict[str, asyncio.Event] = {}  # set when the worker leaves, or loses a job's lease
        self._nudges: dict[str, asyncio.Event] = {}  # set by a pushed cancel: look at the job now (1.204.0)
        self._wake = asyncio.Event()
        self._draining = False
        self.started_at = datetime.now(timezone.utc)

    def kinds_now(self) -> list[str]:
        return sorted(self.kinds if self.kinds is not None else KINDS)

    def wake(self) -> None:
        self._wake.set()

    async def _seen(self) -> None:
        try:
            await self.queue.worker_seen(self.id, host=socket.gethostname(), role=self.role, kinds=self.kinds_now(),
                                         concurrency=self.concurrency, running=len(self.running),
                                         started_at=self.started_at)  # fmt: skip
        except Exception:
            logger.exception("Could not record this worker as alive")

    def _heard_cancel(self, data: dict[str, Any]) -> None:
        if data.get("resync"):
            targets = list(self._nudges.values())
        else:
            nudge = self._nudges.get(str(data.get("id")))
            targets = [nudge] if nudge else []
        for nudge in targets:
            nudge.set()

    async def run_forever(self) -> None:
        on_enqueue(self.wake)
        signals = self.queue.db.signals
        unsubscribe = [signals.subscribe("jobs", lambda _data: self.wake()),
                       signals.subscribe("job.cancel", self._heard_cancel)]  # fmt: skip
        poll = POLL_MIN
        last_recover = last_seen = last_purge = 0.0
        try:
            await self._seen()
            while not self._draining:
                clock = time.monotonic()
                if clock - last_recover >= RECOVER_EVERY:
                    last_recover = clock
                    with contextlib.suppress(Exception):
                        back = await self.queue.recover_expired()
                        if back:
                            logger.warning("%d job(s) whose worker stopped answering were queued again", back)
                if clock - last_seen >= SEEN_EVERY:
                    last_seen = clock
                    await self._seen()
                if clock - last_purge >= PURGE_EVERY:
                    last_purge = clock
                    with contextlib.suppress(Exception):
                        await self.queue.purge()
                took = await self._fill()
                poll = POLL_MIN if took else min(POLL_MAX, poll * 2)
                self._wake.clear()
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self._wake.wait(), poll)
        finally:
            off_enqueue(self.wake)
            for stop in unsubscribe:
                stop()

    async def _fill(self) -> int:
        """Claim jobs until every slot is busy or the queue is empty; returns how many were taken."""
        if vault.locked():  # a job's details are encrypted until the case vault is unlocked
            return 0
        took = 0
        while len(self.running) < self.concurrency and not self._draining:
            try:
                claimed = await self.queue.claim(self.id, self.kinds_now(), self.lease)
            except Exception:
                logger.exception("Could not take a job from the queue")
                return took
            if claimed is None:
                return took
            took += 1
            stop = asyncio.Event()
            self._stops[claimed.id] = stop
            self.running[claimed.id] = asyncio.create_task(self._run(claimed, stop), name=f"job-{claimed.id}")
        return took

    async def _run(self, claimed: Job, stop: asyncio.Event) -> None:
        try:
            # 1.205.0: the job's span continues the trace of whoever queued it, on whichever server runs it
            with tracing.span(f"job {claimed.kind}", kind=tracing.SpanKind.CONSUMER, parent=claimed.trace_parent,
                              attributes={"argus.job.id": claimed.id, "argus.job.kind": claimed.kind,
                                          "argus.job.attempt": claimed.attempts}) as current:  # fmt: skip
                outcome = await self._attempt(claimed, stop)
                if current.is_recording():
                    current.set_attribute("argus.job.outcome", outcome)
                    if outcome in ("failed", "timed_out"):
                        tracing.failed(current, outcome)
        except Exception:
            logger.exception("Job %s (%s) could not be recorded", claimed.id, claimed.kind)
        finally:
            self.running.pop(claimed.id, None)
            self._stops.pop(claimed.id, None)
            self._works.pop(claimed.id, None)
            self._leavings.pop(claimed.id, None)
            self._nudges.pop(claimed.id, None)
            self.wake()

    async def _attempt(self, claimed: Job, stop: asyncio.Event) -> str:
        """Run one attempt and record how it ended; returns that (done, failed, lost, cancelled, timed_out or
        released)."""
        kind = KINDS.get(claimed.kind)
        if kind is None:
            await self.queue.fail(claimed.id, self.id, f"No worker can run jobs of kind {claimed.kind}", retry=False)
            return "failed"
        leaving = self._leavings.setdefault(claimed.id, asyncio.Event())
        nudge = self._nudges.setdefault(claimed.id, asyncio.Event())
        if self._draining:
            leaving.set()
        work = asyncio.create_task(kind.run(Context(claimed, self.app, stop, leaving)), name=f"job-{claimed.kind}")
        self._works[claimed.id] = work
        lost = cancelled = timed_out = False
        deadline = time.monotonic() + kind.timeout
        beat = max(1.0, self.lease / 3)
        while not work.done():
            wait = min(beat, max(0.0, deadline - time.monotonic()))
            nudged = asyncio.ensure_future(nudge.wait())  # a pushed cancel: look now rather than at the beat
            await asyncio.wait({work, nudged}, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
            nudged.cancel()
            nudge.clear()
            if work.done():
                break
            if time.monotonic() >= deadline:
                timed_out = True
                work.cancel()
                break
            try:
                asked = await self.queue.heartbeat(claimed.id, self.id, self.lease)
            except Exception:
                logger.exception("Could not renew the lease on job %s", claimed.id)
                continue  # the lease still has time; try again at the next beat
            if asked is None:  # the lease ran out and the job went to another worker
                lost = True
                leaving.set()  # a handler hands its work over; otherwise it is stopped after a grace period
                await self._grace(work)
                break
            if asked:
                cancelled = True
                stop.set()  # a handler may stop cleanly; otherwise it is stopped after a grace period
                await self._grace(work)
                break
        try:
            result = await work
        except asyncio.CancelledError:
            result, failure = None, "cancelled"
        except Released:
            result, failure = None, "released"
        except PermanentError as exc:
            result, failure = None, str(exc) or type(exc).__name__
            if not (lost or cancelled):
                await self.queue.fail(claimed.id, self.id, failure, retry=False)
                return "failed"
        except Exception as exc:  # noqa: BLE001 - recorded on the job and retried, never raised
            logger.warning("Job %s (%s) failed: %s", claimed.id, claimed.kind, exc)
            result, failure = None, f"{type(exc).__name__}: {exc}"
            if not (lost or cancelled):
                await self.queue.fail(claimed.id, self.id, failure)
                return "failed"
        else:
            failure = ""
        if lost:
            logger.warning("Job %s was given to another worker after this one stopped renewing it", claimed.id)
            return "lost"
        if cancelled:
            await self.queue.stopped(claimed.id, self.id)
            return "cancelled"
        if timed_out:
            await self.queue.fail(claimed.id, self.id, f"It took longer than {round(kind.timeout)} seconds")
            return "timed_out"
        if failure in ("cancelled", "released"):
            await self.queue.release(claimed.id, self.id)  # the worker is leaving: another one takes it
            return "released"
        await self.queue.complete(claimed.id, self.id, result or {})
        return "done"

    @staticmethod
    async def _grace(work: asyncio.Task[Any]) -> None:
        """Give a handler asked to stop a little time to do so cleanly, then stop it."""
        await asyncio.wait({work}, timeout=GRACE)
        if not work.done():
            work.cancel()

    async def drain(self, timeout: float = 20.0) -> None:
        """Stop taking jobs, let running ones finish for up to ``timeout`` seconds, then stop the rest and give
        them back to the queue for another worker."""
        self._draining = True
        for leaving in self._leavings.values():
            leaving.set()  # long jobs (scans) hand their work over at once rather than wait to be stopped
        self.wake()
        tasks = list(self.running.values())
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=timeout)
            for job_id, work in list(self._works.items()):
                if self.running.get(job_id) in pending:
                    work.cancel()  # the attempt sees it and releases the job
            if pending:
                _, stuck = await asyncio.wait(pending, timeout=10)
                for task in stuck:
                    task.cancel()
                await asyncio.gather(*stuck, return_exceptions=True)
        with contextlib.suppress(Exception):
            await self.queue.worker_gone(self.id)
