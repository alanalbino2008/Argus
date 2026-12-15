"""1.204.0: servers tell each other about their work at once (PostgreSQL NOTIFY; in-process on SQLite).

The tests use two independent connections ("pods") to one database, so with ARGUS_TEST_DATABASE_URL they check
that a signal really crosses from one PostgreSQL connection to another.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from sqlalchemy import text

from argus.core.engine import ArgusEngine
from argus.core.events import EventBus
from argus.core.models import EntityType, InvestigationStatus, ScanConfig
from argus.jobs import worker as W
from argus.jobs.queue import JobQueue
from argus.storage import Database
from argus.storage import signals as S
from argus.storage.migrate import upgrade_database
from argus.storage.recorder import InvestigationRecorder
from argus.storage.repository import InvestigationRepository
from tests.conftest import PG_URL, database_url
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_engine import FanOutModule
from tests.test_jobs import kinds  # noqa: F401 - fixture
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures


@pytest.fixture
async def pods(tmp_path):
    url = database_url(tmp_path, "signals.db")
    a, b = Database(url), Database(url)
    await upgrade_database(a)
    yield a, b
    await a.dispose()
    await b.dispose()


async def heard_on(db: Database, topic: str) -> list[dict]:
    heard: list[dict] = []
    db.signals.subscribe(topic, heard.append)
    await until(lambda: db.signals.connected)  # PostgreSQL: its listening connection is up
    heard.clear()  # (the first connection nudges every listener once)
    return heard


async def until(condition, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await asyncio.sleep(0.02)


async def test_a_signal_reaches_the_other_server(pods):
    a, b = pods
    heard = await heard_on(b, "job")
    others = await heard_on(b, "other")
    await a.signals.publish("job", {"id": "job_1", "status": "done"})
    await until(lambda: heard)
    assert heard == [{"id": "job_1", "status": "done"}] and others == []
    assert a.signals.sent == 1 and b.signals.received >= 1
    # too big for a NOTIFY: it still arrives, without its details (the listener reads the database)
    await a.signals.publish("job", {"id": "x" * 9000})
    await until(lambda: len(heard) == 2)
    assert heard[1] == ({} if a.signals.postgres else {"id": "x" * 9000})
    assert await b.signals.wait("job", lambda d: d.get("id") == "job_2", 0.2) is False
    waiting = asyncio.create_task(b.signals.wait("job", lambda d: d.get("id") == "job_2", 5))
    await asyncio.sleep(0.05)
    await a.signals.publish("job", {"id": "job_3"})
    await a.signals.publish("job", {"id": "job_2"})
    assert await waiting is True
    assert a.signals.state()["mode"] == ("postgres" if PG_URL else "local")


async def test_a_broken_listener_does_not_stop_the_others(pods):
    a, b = pods

    def broken(_data):
        raise RuntimeError("bug in a listener")

    b.signals.subscribe("job", broken)
    heard = await heard_on(b, "job")
    await a.signals.publish("job", {"id": "job_1"})
    await until(lambda: heard)


@pytest.mark.skipif(not PG_URL, reason="the listening connection is PostgreSQL's")
async def test_the_listener_comes_back_after_losing_its_connection(pods, monkeypatch):
    a, b = pods
    monkeypatch.setattr(S, "KEEPALIVE", 0.2)
    heard = await heard_on(b, "job")
    async with a.engine.connect() as conn:  # the database drops b's listening connection
        await conn.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                                "WHERE query LIKE 'LISTEN%' AND pid <> pg_backend_pid()"))  # fmt: skip
        await conn.commit()
    await until(lambda: b.signals.reconnects >= 1, 10)
    await until(lambda: b.signals.connected, 10)
    assert {"resync": True} in heard  # told to look again: it may have missed something
    await a.signals.publish("job", {"id": "after"})
    await until(lambda: {"id": "after"} in heard)


async def test_publishing_never_fails_the_caller(pods):
    a, _ = pods

    class Broken:
        def connect(self):
            raise OSError("the database went away")

    engine = a.engine
    if a.signals.postgres:
        a.engine = Broken()  # type: ignore[assignment]
    try:
        await a.signals.publish("job", {"id": "job_1"})  # no exception
    finally:
        a.engine = engine


# ------------------------------------------------------------------ what listens
async def test_a_job_queued_on_one_server_wakes_the_workers_on_another(pods, kinds, monkeypatch):  # noqa: F811
    a, b = pods
    monkeypatch.setattr(W, "POLL_MIN", 60.0)  # only a signal can wake the idle worker in time
    monkeypatch.setattr(W, "POLL_MAX", 60.0)
    ran = asyncio.Event()

    @W.job("demo.signal")
    async def demo(ctx):
        ran.set()
        return {}

    worker = W.Worker(JobQueue(b), None, instance_id="pod-b", role="worker", concurrency=1)
    task = asyncio.create_task(worker.run_forever())
    await until(lambda: b.signals.connected)
    await asyncio.sleep(0.2)  # its first look found nothing: it sleeps for a minute
    monkeypatch.setattr("argus.jobs.queue._wakers", [])  # not the in-process wake-up: the signal
    await JobQueue(a).enqueue("demo.signal")
    await asyncio.wait_for(ran.wait(), 5)
    await worker.drain(timeout=1)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_a_job_cancelled_on_one_server_stops_at_once_on_another(pods, kinds):  # noqa: F811
    a, b = pods
    started, stopped = asyncio.Event(), asyncio.Event()

    @W.job("demo.long")
    async def long(ctx):
        started.set()
        await ctx.stop.wait()
        stopped.set()
        return {}

    worker = W.Worker(JobQueue(b), None, instance_id="pod-b", role="worker", concurrency=1, lease_seconds=300)
    task = asyncio.create_task(worker.run_forever())  # it renews its lease every 100 s
    job = await JobQueue(a).enqueue("demo.long")
    await asyncio.wait_for(started.wait(), 5)
    await until(lambda: b.signals.connected)
    began = time.monotonic()
    assert await JobQueue(a).cancel(job["id"]) == "running"
    await asyncio.wait_for(stopped.wait(), 5)
    await until(lambda: not worker.running)
    assert time.monotonic() - began < 5
    assert (await JobQueue(a).get(job["id"]))["status"] == "cancelled"
    await worker.drain(timeout=1)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_a_scan_cancelled_on_one_server_stops_at_once_on_another(pods):
    a, b = pods
    config = ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=4)
    engine = ArgusEngine(config, bus=EventBus(), modules={"fan_out": FanOutModule(fan=3, delay=0.2)})
    # checkpoints (and so heartbeats) a minute apart: only the signal can stop it in time
    recorder = InvestigationRecorder(InvestigationRepository(a), engine, flush_interval=60, owner="pod-a")
    await recorder.start()
    await until(lambda: a.signals.connected)
    scan = asyncio.create_task(engine.start())
    await asyncio.sleep(0.3)
    assert await InvestigationRepository(b).request_cancel(engine.investigation_id) is True
    await asyncio.wait_for(scan, timeout=5)
    await recorder.finish()
    stored = await InvestigationRepository(b).get_investigation(engine.investigation_id)
    assert stored.status == InvestigationStatus.CANCELLED


async def test_each_checkpoint_is_signalled(pods):
    a, b = pods
    heard = await heard_on(b, "scan")
    config = ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=1)
    engine = ArgusEngine(config, bus=EventBus(), modules={"fan_out": FanOutModule(fan=2, delay=0)})
    recorder = InvestigationRecorder(InvestigationRepository(a), engine, flush_interval=60, owner="pod-a")
    await recorder.start()
    await engine.start()
    await recorder.flush()
    await recorder.flush()  # nothing new: not signalled again
    await recorder.finish()  # the end always is
    await until(lambda: len(heard) >= 2)
    await asyncio.sleep(0.2)
    mine = [h for h in heard if h.get("id") == engine.investigation_id]
    assert len(mine) == 2 and mine[-1]["status"] == "completed" and mine[-1]["nodes"] == engine.graph.node_count


# ------------------------------------------------------------------ the server
def test_owner_settings_saved_on_another_server_apply_at_once(console, clock, monkeypatch):  # noqa: F811
    from argus.api import server

    c = console
    applied: list[int] = []

    async def counted(app) -> None:
        applied.append(1)

    monkeypatch.setattr(server, "_apply_stored_config", counted)

    async def start():
        return asyncio.create_task(server._config_sync(c.app, every=60))

    task = c.portal.call(start)

    async def another_server_saves():
        await asyncio.sleep(0.05)
        await c.app.state.db.signals.publish("config", {})
        await until(lambda: applied)
        task.cancel()

    c.portal.call(another_server_saves)  # at once, not after the minute (nor the server's own half minute)
    assert applied


def test_the_console_waits_for_a_job_to_finish(console, clock):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    jobs = c.app.state.jobs
    job = c.portal.call(lambda: jobs.enqueue("nobody_runs_this"))
    assert c.get(f"/api/owner/console/jobs/{job['id']}").json()["status"] == "queued"  # no wait: at once

    async def run_it_soon():
        claimed = await jobs.claim("pod-b:1", ["nobody_runs_this"], 60)

        async def later():
            await asyncio.sleep(0.4)
            await jobs.complete(claimed.id, "pod-b:1", {"ok": True})

        asyncio.get_running_loop().create_task(later())

    c.portal.call(run_it_soon)
    began = time.monotonic()
    done = c.get(f"/api/owner/console/jobs/{job['id']}", params={"wait": 20}).json()
    assert done["status"] == "done" and time.monotonic() - began < 3
    began = time.monotonic()
    other = c.portal.call(lambda: jobs.enqueue("nobody_runs_this"))
    assert c.get(f"/api/owner/console/jobs/{other['id']}", params={"wait": 0.5}).json()["status"] == "queued"
    assert time.monotonic() - began < 3
    assert c.get(f"/api/owner/console/jobs/{other['id']}", params={"wait": 26}).status_code == 422
    body = c.get("/api/owner/console/jobs").json()
    assert body["signals"]["mode"] in ("local", "postgres") and body["signals"]["connected"] in (True, False)
    names = {h["name"] for h in c.get("/api/owner/console/overview").json()["health"]}
    assert ("Updates between servers" in names) == bool(PG_URL)
