"""1.202.0: scans as queued jobs on workers, carried on by another worker when theirs stops."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC

import pytest

from argus.core import engine as engine_module
from argus.core.engine import ArgusEngine
from argus.core.models import EntityType, InvestigationStatus, ScanConfig
from argus.jobs import worker as W
from argus.storage import Database, InvestigationRecorder, InvestigationRepository
from argus.storage.migrate import upgrade_database
from tests.conftest import database_url
from tests.test_engine import FanOutModule

SCAN = {"target": "example.com", "max_depth": 2, "purpose": "worker test", "authorized": True}


def config(depth: int = 2) -> ScanConfig:
    return ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=depth)


# ------------------------------------------------------------------ the engine
async def test_a_resumed_scan_skips_what_was_finished_and_finds_the_same():
    whole = ArgusEngine(config(), modules={"fan_out": FanOutModule(fan=2)})
    await whole.start()
    every = {e.id for e in whole.graph.get_all_entities()}
    # every entity it looked into was finished with (those at the depth limit are only recorded)
    assert whole.done_ids == {e.id for e in whole.graph.get_all_entities() if e.depth < 2} and len(every) == 7
    seed = next(e for e in whole.graph.get_all_entities() if e.depth == 0)

    module = FanOutModule(fan=2)
    resumed = ArgusEngine(config(), investigation_id=whole.investigation_id, modules={"fan_out": module})
    resumed.resume(whole.graph, {seed.id})
    assert resumed.resumed_from == whole.graph.node_count
    await resumed.start()
    assert "example.com" not in module.calls  # the seed was finished: not asked again
    assert sorted(module.calls) == sorted(e.value for e in whole.graph.get_all_entities() if e.depth == 1)
    assert {e.id for e in resumed.graph.get_all_entities()} == every
    assert resumed.investigation.status == InvestigationStatus.COMPLETED


async def test_handing_over_leaves_the_scan_running():
    engine = ArgusEngine(config(), modules={"fan_out": FanOutModule(fan=2, delay=0.2)})
    runner = asyncio.create_task(engine.start())
    await asyncio.sleep(0.05)
    engine.hand_over()
    await runner
    assert engine.handed_over and not engine.is_running
    assert engine.investigation.status == InvestigationStatus.RUNNING  # not cancelled: another worker carries on
    assert engine.investigation.completed_at is None


async def test_checkpoints_record_progress(tmp_path):
    db = Database(database_url(tmp_path, "progress.db"))
    await upgrade_database(db)
    repo = InvestigationRepository(db)
    engine = ArgusEngine(config(1), modules={"fan_out": FanOutModule(fan=2)})
    recorder = InvestigationRecorder(repo, engine, flush_interval=0.05)
    await recorder.start()
    assert await repo.resume_state(engine.investigation_id) is None  # nothing found yet
    await engine.start()
    await recorder.finish()
    graph, done = await repo.resume_state(engine.investigation_id)
    assert graph.node_count == 3 and done == engine.done_ids and len(done) == 1  # the seed (the rest: depth limit)
    await db.dispose()


# ------------------------------------------------------------------ on the server
@pytest.fixture
def fan(monkeypatch):
    module = FanOutModule(fan=2)
    monkeypatch.setattr(engine_module, "get_default_modules", lambda: {"fan_out": module})
    return module


def settled(c, inv_id: str, seconds: float = 20.0) -> dict:
    until = time.monotonic() + seconds
    while True:
        inv = c.get(f"/api/investigation/{inv_id}").json()
        status = inv.get("status") or inv.get("investigation", {}).get("status")
        if status in ("completed", "cancelled", "failed") or time.monotonic() > until:
            return inv
        time.sleep(0.05)


def scan_job(c, inv_id: str) -> dict:
    return c.portal.call(lambda: c.app.state.jobs.by_key(f"scan:{inv_id}"))


def status_of(inv: dict) -> str:
    return inv.get("status") or inv.get("investigation", {}).get("status")


def test_turned_off_scans_run_in_the_web_server(make_client, fan):
    c = make_client(scans_on_workers="false")
    inv_id = c.post("/api/scan", json=SCAN).json()["investigation_id"]
    assert status_of(settled(c, inv_id)) == "completed"
    assert scan_job(c, inv_id) is None


def test_by_default_a_scan_runs_as_a_job_on_a_worker(make_client, fan):
    c = make_client()  # 2.0.0: on by default; a single process (role "all") is its own worker
    assert c.app.state.settings.scans_on_workers is True and c.app.state.settings.role == "all"
    inv_id = c.post("/api/scan", json=SCAN).json()["investigation_id"]
    assert status_of(settled(c, inv_id)) == "completed"
    until = time.monotonic() + 10
    while (job := scan_job(c, inv_id))["status"] != "done" and time.monotonic() < until:
        time.sleep(0.05)
    assert job["kind"] == "scan.run" and job["result"]["status"] == "completed" and job["result"]["nodes"] == 7
    assert c.get(f"/api/investigation/{inv_id}/graph").status_code == 200


def test_cancelling_a_waiting_scan(make_client, fan):
    c = make_client(scans_on_workers="true", role="api")
    inv_id = c.post("/api/scan", json=SCAN).json()["investigation_id"]
    from argus.api import server

    held = c.portal.call(lambda: server._scans_held_by_jobs(c.app))
    assert held == [inv_id]  # the janitor leaves it alone: it is waiting for a worker
    done = c.post(f"/api/investigation/{inv_id}/cancel")
    assert done.status_code == 200 and done.json()["status"] == "cancelled"
    assert status_of(c.get(f"/api/investigation/{inv_id}").json()) == "cancelled"
    assert scan_job(c, inv_id)["status"] == "cancelled"


def test_a_crashed_worker_s_scan_is_carried_on_by_another(make_client, monkeypatch):
    """Chaos: the state a worker leaves when it dies mid-scan (killed: nothing more written), then a healthy
    worker takes the scan over."""
    from datetime import datetime, timedelta

    from sqlalchemy import update

    from argus.storage.db import JobRow

    seeded = FanOutModule(fan=2)
    monkeypatch.setattr(engine_module, "get_default_modules", lambda: {"fan_out": seeded})
    c = make_client(scans_on_workers="true", role="api")  # nothing runs it yet
    inv_id = c.post("/api/scan", json=SCAN).json()["investigation_id"]
    repo, jobs = c.app.state.repo, c.app.state.jobs

    async def crash_midway() -> None:
        # What the dead worker had done: the seed and its children found and saved, the seed finished.
        partial = ArgusEngine(config(1), investigation_id=inv_id, modules={"fan_out": FanOutModule(fan=2)})
        await partial.start()
        inv = await repo.get_investigation(inv_id)
        inv.status = InvestigationStatus.RUNNING
        await repo.save_investigation(inv)
        await repo.save_graph(partial.graph)
        seed = next(e.id for e in partial.graph.get_all_entities() if e.depth == 0)
        await repo.save_progress(inv_id, {seed})
        claimed = await jobs.claim("dead-pod:1", ["scan.run"], 30)
        await repo.claim(inv_id, "dead-pod")
        async with c.app.state.db.session() as s, s.begin():  # its lease ran out
            await s.execute(update(JobRow).where(JobRow.id == claimed.id)
                            .values(lease_until=datetime.now(UTC) - timedelta(seconds=1)))  # fmt: skip

    c.portal.call(crash_midway)
    from argus.api import server

    assert c.portal.call(lambda: server._scans_held_by_jobs(c.app)) == [inv_id]  # the janitor leaves it
    assert c.portal.call(jobs.recover_expired) == 1
    module = FanOutModule(fan=2)
    monkeypatch.setattr(engine_module, "get_default_modules", lambda: {"fan_out": module})
    from argus.jobs import handlers  # noqa: F401 - the scan job's handler

    healthy = W.Worker(jobs, c.app, instance_id="healthy-pod", role="worker", concurrency=1)

    async def run_healthy() -> None:
        task = asyncio.create_task(healthy.run_forever())
        try:
            for _ in range(400):
                job = await jobs.by_key(f"scan:{inv_id}")
                if job["status"] == "done":
                    return
                await asyncio.sleep(0.05)
        finally:
            await healthy.drain(timeout=1)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    c.portal.call(run_healthy)
    job = scan_job(c, inv_id)
    assert job["status"] == "done" and job["attempts"] == 2 and job["result"]["resumed_from"] == 3
    assert "example.com" not in module.calls  # the seed was finished before the crash
    inv = c.get(f"/api/investigation/{inv_id}").json()
    assert status_of(inv) == "completed"
    graph = c.portal.call(lambda: repo.load_graph(inv_id))
    assert graph.node_count == 7  # everything, found once


def test_a_stopping_worker_hands_its_scan_over(make_client, monkeypatch):
    slow = FanOutModule(fan=2, delay=0.3)
    monkeypatch.setattr(engine_module, "get_default_modules", lambda: {"fan_out": slow})
    c = make_client(scans_on_workers="true", role="api")
    inv_id = c.post("/api/scan", json=SCAN).json()["investigation_id"]
    jobs = c.app.state.jobs
    from argus.jobs import handlers  # noqa: F401

    leaving = W.Worker(jobs, c.app, instance_id="leaving-pod", role="worker", concurrency=1)

    async def start_then_stop() -> None:
        task = asyncio.create_task(leaving.run_forever())
        for _ in range(200):
            if slow.calls:
                break
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.4)  # the seed finished; its children are under way
        await leaving.drain(timeout=5)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    c.portal.call(start_then_stop)
    job = scan_job(c, inv_id)
    assert job["status"] == "queued" and job["attempts"] == 0  # handed back; not counted as a failure
    inv = c.get(f"/api/investigation/{inv_id}").json()
    assert status_of(inv) == "running"  # waiting for the next worker, not cancelled
    graph, done = c.portal.call(lambda: c.app.state.repo.resume_state(inv_id))
    assert graph.node_count >= 3 and done
