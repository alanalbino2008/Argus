"""1.201.0: the durable job queue, the worker that runs it, and the server roles.

The queue tests use two independent connections ("pods") to one database, so with ARGUS_TEST_DATABASE_URL they
check on PostgreSQL that two workers never take the same job.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from argus.jobs import queue as Q
from argus.jobs import worker as W
from argus.jobs.queue import JobQueue
from argus.storage import Database
from argus.storage.db import JobRow
from argus.storage.migrate import upgrade_database
from tests.conftest import database_url
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures

T0 = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
async def pods(tmp_path):
    url = database_url(tmp_path, "jobs.db")
    a, b = Database(url), Database(url)
    await upgrade_database(a)
    yield JobQueue(a), JobQueue(b)
    await a.dispose()
    await b.dispose()


async def row(q: JobQueue, job_id: str) -> JobRow:
    async with q.db.session() as s:
        found = await s.get(JobRow, job_id)
        assert found is not None
        return found


# ------------------------------------------------------------------ the queue
async def test_queued_claimed_and_done(pods):
    q, _ = pods
    job = await q.enqueue("demo", {"case": "secret detail"}, workspace_id="ws1", requested_by="owner", now=T0)
    assert job["status"] == "queued" and "payload" not in job and job["requested_by"] == "owner"
    assert await q.claim("w1", ["other"], 60, now=T0) is None  # only the kinds a worker runs
    claimed = await q.claim("w1", ["demo"], 60, now=T0)
    assert claimed is not None and claimed.payload == {"case": "secret detail"} and claimed.attempts == 1
    assert await q.claim("w2", ["demo"], 60, now=T0) is None  # taken
    assert await q.heartbeat(claimed.id, "w1", 60, now=T0) is False
    assert await q.complete(claimed.id, "w2", {"x": 1}) is False  # not w2's job
    assert await q.complete(claimed.id, "w1", {"found": 3}, now=T0)
    done = await q.get(claimed.id)
    assert done["status"] == "done" and done["result"] == {"found": 3} and done["worker"] is None


async def test_a_job_asked_for_twice_is_queued_once(pods):
    q, other = pods
    first = await q.enqueue("demo", idempotency_key="check:2026-12-15T09")
    again = await other.enqueue("demo", {"different": True}, idempotency_key="check:2026-12-15T09")
    assert again["id"] == first["id"]
    async with q.db.session() as s:
        assert len((await s.scalars(select(JobRow))).all()) == 1


async def test_waits_for_its_time_and_goes_by_priority(pods):
    q, _ = pods
    later = await q.enqueue("demo", delay=60, now=T0)
    low = await q.enqueue("demo", priority=200, now=T0)
    high = await q.enqueue("demo", priority=10, now=T0 + timedelta(seconds=1))
    first = await q.claim("w", ["demo"], 60, now=T0 + timedelta(seconds=2))
    second = await q.claim("w", ["demo"], 60, now=T0 + timedelta(seconds=2))
    assert [first.id, second.id] == [high["id"], low["id"]]
    assert await q.claim("w", ["demo"], 60, now=T0 + timedelta(seconds=2)) is None
    assert (await q.claim("w", ["demo"], 60, now=T0 + timedelta(seconds=61))).id == later["id"]


async def test_a_busy_workspace_does_not_hold_up_the_others(pods):
    q, _ = pods
    for n in range(3):
        await q.enqueue("demo", workspace_id="busy", now=T0 + timedelta(seconds=n))
    quiet = await q.enqueue("demo", workspace_id="quiet", now=T0 + timedelta(seconds=10))
    now = T0 + timedelta(seconds=20)
    first = await q.claim("w", ["demo"], 60, now=now)
    assert first.workspace_id == "busy"  # the oldest, while nothing is running
    second = await q.claim("w", ["demo"], 60, now=now)
    assert second.id == quiet["id"]  # "busy" has a job running: the other workspace goes next
    third = await q.claim("w", ["demo"], 60, now=now)
    assert third.workspace_id == "busy"


async def test_failures_back_off_then_give_up(pods, monkeypatch):
    q, _ = pods
    monkeypatch.setattr(Q.random, "random", lambda: 0.5)  # no jitter
    job = await q.enqueue("demo", max_attempts=2, now=T0)
    claimed = await q.claim("w", ["demo"], 60, now=T0)
    assert await q.fail(claimed.id, "w", "HTTP 503", now=T0) == "queued"
    found = await row(q, job["id"])
    assert found.last_error == "HTTP 503" and Q._aware(found.run_after) == T0 + timedelta(seconds=10)
    assert await q.claim("w", ["demo"], 60, now=T0 + timedelta(seconds=5)) is None  # backing off
    claimed = await q.claim("w", ["demo"], 60, now=T0 + timedelta(seconds=10))
    assert claimed.attempts == 2
    assert await q.fail(claimed.id, "w", "HTTP 503 again", now=T0) == "dead"
    assert (await q.get(job["id"]))["finished_at"] is not None
    assert await q.retry(job["id"], now=T0) is True
    claimed = await q.claim("w", ["demo"], 60, now=T0)
    assert claimed.attempts == 1  # attempts start again
    assert await q.fail(claimed.id, "w", "the case was deleted", retry=False) == "failed"
    assert await q.retry("job_missing") is None
    assert await q.retry(job["id"]) is True and await q.retry(job["id"]) is False  # waiting already
    assert [Q.backoff(n, rng=lambda: 0.5) for n in (1, 2, 3, 20)] == [10.0, 20.0, 40.0, 3600.0]
    assert 7.5 <= Q.backoff(1) <= 12.5


async def test_a_vanished_worker_s_jobs_go_to_another(pods):
    q, other = pods
    job = await q.enqueue("demo", max_attempts=2, now=T0)
    await q.claim("crashed", ["demo"], 30, now=T0)
    assert await other.recover_expired(now=T0 + timedelta(seconds=29)) == 0  # its lease has time left
    assert await other.recover_expired(now=T0 + timedelta(seconds=31)) == 1
    assert (await q.get(job["id"]))["status"] == "queued"
    later = T0 + timedelta(seconds=40)
    taken = await other.claim("healthy", ["demo"], 30, now=later)
    assert taken.id == job["id"] and taken.attempts == 2
    assert await q.heartbeat(job["id"], "crashed", 30) is None  # the old worker must drop it
    assert await q.complete(job["id"], "crashed", {}) is False
    assert await other.recover_expired(now=later + timedelta(seconds=31)) == 1  # out of attempts this time
    dead = await q.get(job["id"])
    assert dead["status"] == "dead" and "stopped answering" in dead["last_error"]


async def test_cancel_and_release(pods):
    q, _ = pods
    waiting = await q.enqueue("demo", now=T0)
    assert await q.cancel(waiting["id"]) == "cancelled"
    assert await q.claim("w", ["demo"], 60, now=T0) is None
    running = await q.enqueue("demo", now=T0)
    await q.claim("w", ["demo"], 60, now=T0)
    assert await q.cancel(running["id"]) == "running"
    assert await q.heartbeat(running["id"], "w", 60) is True  # the worker sees it was asked to stop
    assert await q.stopped(running["id"], "w")
    assert (await q.get(running["id"]))["status"] == "cancelled"
    assert await q.cancel("job_missing") is None
    given_back = await q.enqueue("demo", now=T0)
    await q.claim("w", ["demo"], 60, now=T0)
    assert await q.release(given_back["id"], "w")
    found = await q.get(given_back["id"])
    assert found["status"] == "queued" and found["attempts"] == 0 and found["worker"] is None


async def test_old_jobs_are_forgotten(pods):
    q, _ = pods
    jobs = {}
    for name, status, age in (("done_old", "done", 8), ("done_new", "done", 6), ("dead_old", "dead", 31),
                              ("dead_new", "dead", 29), ("queued", "queued", 90)):  # fmt: skip
        jobs[name] = (await q.enqueue("demo", now=T0))["id"]
        async with q.db.session() as s, s.begin():
            await s.execute(update(JobRow).where(JobRow.id == jobs[name])
                            .values(status=status, finished_at=T0 - timedelta(days=age)))  # fmt: skip
    await q.worker_seen("gone", host="h", role="worker", kinds=[], concurrency=1, running=0, started_at=T0,
                        now=T0 - timedelta(days=2))  # fmt: skip
    assert await q.purge(now=T0) == 2
    left = {name for name, job_id in jobs.items() if await q.get(job_id)}
    assert left == {"done_new", "dead_new", "queued"}
    assert (await q.summary(now=T0))["workers"] == []


async def test_two_workers_never_take_the_same_job(pods):
    a, b = pods
    for n in range(30):
        await a.enqueue("demo", {"n": n}, workspace_id=f"ws{n % 4}")
    taken: list[str] = []

    async def drain(q: JobQueue, name: str) -> None:
        while (job := await q.claim(name, ["demo"], 60)) is not None:
            taken.append(job.id)

    await asyncio.gather(*(drain(q, f"w{i}") for i, q in enumerate((a, b, a, b))))
    assert len(taken) == 30 and len(set(taken)) == 30


async def test_summary_and_health(pods):
    q, _ = pods
    now = datetime.now(timezone.utc)
    summary = await q.summary(now=now)
    assert summary["counts"]["queued"] == 0 and Q.health(summary)["status"] == "ok"
    await q.enqueue("demo", now=now - timedelta(minutes=10))
    summary = await q.summary(now=now)
    assert summary["oldest_wait_seconds"] >= 600 and summary["live_workers"] == 0
    line = Q.health(summary)
    assert line["status"] == "error" and "no worker is running" in line["detail"]
    await q.worker_seen("w1", host="h", role="all", kinds=["demo"], concurrency=4, running=1, started_at=now, now=now)
    summary = await q.summary(now=now)
    assert summary["live_workers"] == 1 and Q.health(summary)["status"] == "ok"
    summary = await q.summary(now=now + timedelta(minutes=10))
    assert summary["workers"][0]["live"] is False
    claimed = await q.claim("w1", ["demo"], 60, now=now)
    await q.fail(claimed.id, "w1", "boom", retry=False)
    summary = await q.summary(now=now)
    assert summary["failures"][0]["last_error"] == "boom" and Q.health(summary)["status"] == "warn"
    assert summary["kinds"] == [{"kind": "demo", "failed": 1}]


# ------------------------------------------------------------------ the worker
@pytest.fixture
def kinds(monkeypatch):
    registry: dict[str, W.Kind] = {}
    monkeypatch.setattr(W, "KINDS", registry)
    monkeypatch.setattr(W, "POLL_MIN", 0.01)
    monkeypatch.setattr(W, "POLL_MAX", 0.05)
    monkeypatch.setattr(Q, "BACKOFF_BASE", 0.0)
    monkeypatch.setattr(W, "GRACE", 0.2)  # a job asked to stop gets this long before it is stopped
    return registry


async def settled(q: JobQueue, job_id: str, *, seconds: float = 10.0) -> dict:
    until = time.monotonic() + seconds
    while True:
        job = await q.get(job_id)
        if job["status"] not in ("queued", "running") or time.monotonic() > until:
            return job
        await asyncio.sleep(0.02)


async def test_the_worker_runs_retries_and_gives_up(pods, kinds):
    q, _ = pods
    calls: list[int] = []

    @W.job("ok")
    async def ok(ctx: W.Context) -> dict:
        return {"doubled": ctx.job.payload["n"] * 2}

    @W.job("flaky", max_attempts=3)
    async def flaky(ctx: W.Context) -> dict:
        calls.append(ctx.job.attempts)
        if ctx.job.attempts < 3:
            raise ConnectionError("try again")
        return {"on": ctx.job.attempts}

    @W.job("bad")
    async def bad(ctx: W.Context) -> None:
        raise W.PermanentError("the case was deleted")

    assert W.defaults("flaky") == {"max_attempts": 3, "priority": 100} and W.defaults("nothing") == {}
    worker = W.Worker(q, app=None, instance_id="pod-1", role="all", concurrency=2, lease_seconds=5)
    runner = asyncio.create_task(worker.run_forever())
    try:
        good = await q.enqueue("ok", {"n": 21})
        retried = await q.enqueue("flaky", **W.defaults("flaky"))
        broken = await q.enqueue("bad")
        unknown = await q.enqueue("nobody_runs_this")
        assert (await settled(q, good["id"]))["result"] == {"doubled": 42}
        assert (await settled(q, retried["id"]))["result"] == {"on": 3} and calls == [1, 2, 3]
        failed = await settled(q, broken["id"])
        assert failed["status"] == "failed" and failed["last_error"] == "the case was deleted"
        assert (await q.get(unknown["id"]))["status"] == "queued"  # left for a worker that runs that kind
        summary = await q.summary()
        assert [w["id"] for w in summary["workers"]] == [worker.id] and worker.id.startswith("pod-1:")
    finally:
        await worker.drain(timeout=1)
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)
    assert (await q.summary())["workers"] == []  # gone when it stops


async def test_the_owner_stops_a_running_job_and_a_slow_one_times_out(pods, kinds):
    q, _ = pods
    stopped = asyncio.Event()

    @W.job("long")
    async def long(ctx: W.Context) -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            stopped.set()
            raise

    @W.job("slow", timeout=0.2, max_attempts=1)
    async def slow(ctx: W.Context) -> None:
        await asyncio.sleep(60)

    worker = W.Worker(q, app=None, instance_id="pod", role="all", concurrency=2, lease_seconds=3)
    runner = asyncio.create_task(worker.run_forever())
    try:
        job = await q.enqueue("long")
        late = await q.enqueue("slow")
        for _ in range(200):
            if (await q.get(job["id"]))["status"] == "running":
                break
            await asyncio.sleep(0.02)
        await q.cancel(job["id"])
        cancelled = await settled(q, job["id"])
        assert cancelled["status"] == "cancelled" and stopped.is_set()
        timed_out = await settled(q, late["id"])
        assert timed_out["status"] == "dead" and "longer than 0 seconds" in timed_out["last_error"]
    finally:
        await worker.drain(timeout=1)
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)


async def test_shutting_down_gives_unfinished_work_back(pods, kinds):
    q, other = pods
    started = asyncio.Event()

    @W.job("long")
    async def long(ctx: W.Context) -> None:
        started.set()
        await asyncio.sleep(60)

    worker = W.Worker(q, app=None, instance_id="pod", role="worker", concurrency=1, lease_seconds=5)
    runner = asyncio.create_task(worker.run_forever())
    job = await q.enqueue("long")
    await asyncio.wait_for(started.wait(), 5)
    await worker.drain(timeout=0.1)
    runner.cancel()
    await asyncio.gather(runner, return_exceptions=True)
    back = await other.get(job["id"])
    assert back["status"] == "queued" and back["attempts"] == 0 and back["worker"] is None


async def test_a_job_lost_to_another_worker_is_dropped(pods, kinds):
    q, other = pods
    started = asyncio.Event()

    @W.job("long")
    async def long(ctx: W.Context) -> dict:
        started.set()
        await asyncio.sleep(60)
        return {"wrote": True}  # pragma: no cover

    worker = W.Worker(q, app=None, instance_id="slowpod", role="all", concurrency=1, lease_seconds=3)
    runner = asyncio.create_task(worker.run_forever())
    try:
        job = await q.enqueue("long")
        await asyncio.wait_for(started.wait(), 5)
        async with q.db.session() as s, s.begin():  # as if this worker had stalled past its lease
            await s.execute(update(JobRow).where(JobRow.id == job["id"])
                            .values(lease_until=datetime.now(timezone.utc) - timedelta(seconds=1)))  # fmt: skip
        assert await other.recover_expired() == 1
        taken = await other.claim("fastpod", ["long"], 60)
        assert taken is not None
        for _ in range(200):  # the stalled worker notices at its next heartbeat and lets go
            if not worker.running:
                break
            await asyncio.sleep(0.02)
        assert not worker.running
        found = await other.get(job["id"])
        assert found["status"] == "running" and found["worker"] == "fastpod"
    finally:
        await worker.drain(timeout=1)
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)


async def test_nothing_is_taken_while_the_case_vault_is_locked(pods, kinds, monkeypatch):
    q, _ = pods

    @W.job("ok")
    async def ok(ctx: W.Context) -> None:
        return None

    monkeypatch.setattr(W.vault, "locked", lambda: True)
    worker = W.Worker(q, app=None, instance_id="pod", role="all", concurrency=1)
    await q.enqueue("ok")
    assert await worker._fill() == 0
    monkeypatch.setattr(W.vault, "locked", lambda: False)
    assert await worker._fill() == 1
    await asyncio.gather(*worker.running.values())


# ------------------------------------------------------------------ the server's roles
def task_names(c) -> set[str]:
    async def names() -> set[str]:
        return {t.get_name() for t in asyncio.all_tasks() if not t.done()}

    return c.portal.call(names)


def test_roles(make_client):
    everything = make_client()
    assert everything.app.state.worker is not None and {"job-worker", "owner-alerts"} <= task_names(everything)


def test_an_api_server_runs_no_jobs(make_client):
    api = make_client(role="api")
    assert api.app.state.worker is None and "job-worker" not in task_names(api)
    assert "owner-alerts" in task_names(api)


def test_a_worker_runs_jobs_only(make_client):
    worker = make_client(role="worker")
    names = task_names(worker)
    assert "job-worker" in names and "owner-config-sync" in names
    assert not names & {"owner-alerts", "closed-workspaces", "crashed-scan-janitor", "customer-emails"}


async def test_argus_worker_runs_until_stopped(tmp_path, monkeypatch):
    from argus.core.settings import get_settings
    from argus.jobs.runner import run_worker

    monkeypatch.setenv("ARGUS_DATABASE_URL", database_url(tmp_path, "worker.db"))
    monkeypatch.setenv("ARGUS_ROLE", "worker")
    monkeypatch.setenv("ARGUS_BOOTSTRAP_ADMIN_KEY", "argus_test-admin-key-0123456789abcdefghijklmnopqrstu")
    stop = asyncio.Event()
    asyncio.get_running_loop().call_later(0.5, stop.set)
    try:
        assert await asyncio.wait_for(run_worker(stop), 30) == 0
    finally:
        get_settings.cache_clear()


# ------------------------------------------------------------------ the owner console
def test_background_work_in_the_owner_console(console, clock):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    c.post("/api/owner/logout")
    assert c.get("/api/owner/console/jobs").status_code == 401  # the owner's session only
    sign_in(c, clock, secret)
    jobs = c.app.state.jobs
    failed = c.portal.call(lambda: jobs.enqueue("nobody_runs_this", max_attempts=1))
    c.portal.call(lambda: jobs.cancel(failed["id"]))
    body = c.get("/api/owner/console/jobs").json()
    assert body["role"] == "all" and body["counts"]["cancelled"] == 1 and body["live_workers"] == 1
    assert c.get("/api/owner/console/jobs/job_missing").status_code == 404
    assert c.get(f"/api/owner/console/jobs/{failed['id']}").json()["status"] == "cancelled"
    again = c.post(f"/api/owner/console/jobs/{failed['id']}/retry")
    assert again.status_code == 200 and again.json()["status"] == "queued"
    assert c.post(f"/api/owner/console/jobs/{failed['id']}/retry").status_code == 409  # already waiting
    assert c.post(f"/api/owner/console/jobs/{failed['id']}/cancel").json()["status"] == "cancelled"
    assert c.post("/api/owner/console/jobs/job_missing/cancel").status_code == 404
    assert c.post("/api/owner/console/jobs/job_missing/retry").status_code == 404
    for action in ("owner.job_retry", "owner.job_cancel"):
        events = c.get("/api/owner/console/activity", params={"action": action}).json()["events"]
        assert len(events) == 1 and events[0]["resource"] == failed["id"]
    [line] = [h for h in c.get("/api/owner/console/overview").json()["health"] if h["name"] == "Background work"]
    assert line["status"] == "ok"


async def test_a_job_that_stops_cleanly_when_asked(pods, kinds):
    q, _ = pods
    started = asyncio.Event()

    @W.job("polite")
    async def polite(ctx: W.Context) -> dict:
        started.set()
        await ctx.stop.wait()  # e.g. a scan: it saves what it found, then returns
        return {"saved": True}

    worker = W.Worker(q, app=None, instance_id="pod", role="all", concurrency=1, lease_seconds=3)
    runner = asyncio.create_task(worker.run_forever())
    try:
        job = await q.enqueue("polite")
        await asyncio.wait_for(started.wait(), 5)
        await q.cancel(job["id"])
        stopped = await settled(q, job["id"])
        assert stopped["status"] == "cancelled" and stopped["result"] is None
    finally:
        await worker.drain(timeout=1)
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)


async def test_argus_worker_waits_for_the_database(tmp_path, monkeypatch):
    from argus.jobs import runner

    tries: list[int] = []
    real = runner._wait_for_database

    class Refused:
        def __init__(self, *_args, **_kwargs):
            self.engine = self

        def connect(self):
            tries.append(1)
            raise ConnectionRefusedError("the database is still starting")

        async def dispose(self):
            return None

    monkeypatch.setenv("ARGUS_MIGRATE_WAIT_SECONDS", "0")
    monkeypatch.setattr("argus.storage.Database", Refused)
    monkeypatch.setattr(runner.asyncio, "sleep", lambda _s: asyncio.sleep(0))
    with pytest.raises(ConnectionRefusedError):  # gives up after ARGUS_MIGRATE_WAIT_SECONDS
        await real(asyncio.Event())
    assert tries == [1]
    stop = asyncio.Event()
    stop.set()
    await real(stop)  # asked to stop while waiting: returns at once
    assert tries == [1]
