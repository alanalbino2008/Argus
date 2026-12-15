"""1.203.0: one process at a time runs the scheduled background checks.

The lease tests use two independent connections ("pods") to one database, so with ARGUS_TEST_DATABASE_URL they
check on PostgreSQL that two processes never both hold the scheduler lease.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from argus.jobs import leader as L
from argus.jobs.leader import SCHEDULER, Leases, Loop, Scheduler
from argus.storage import Database
from argus.storage.migrate import upgrade_database
from tests.conftest import database_url
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_jobs import task_names
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures

T0 = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
async def pods(tmp_path):
    url = database_url(tmp_path, "leases.db")
    a, b = Database(url), Database(url)
    await upgrade_database(a)
    yield Leases(a), Leases(b)
    await a.dispose()
    await b.dispose()


async def test_one_holder_at_a_time(pods):
    a, b = pods
    assert await a.acquire(SCHEDULER, "pod-a", 30, info={"loops": ["x"]}, now=T0)
    assert not await b.acquire(SCHEDULER, "pod-b", 30, now=T0 + timedelta(seconds=5))  # still running
    assert await a.acquire(SCHEDULER, "pod-a", 30, now=T0 + timedelta(seconds=10))  # renewed
    held = await b.get(SCHEDULER, now=T0 + timedelta(seconds=35))
    assert held["holder"] == "pod-a" and held["live"] and held["since"] == T0.isoformat()
    assert not await b.acquire(SCHEDULER, "pod-b", 30, now=T0 + timedelta(seconds=39))
    # pod-a stopped renewing: once its lease runs out, pod-b takes over
    assert await b.acquire(SCHEDULER, "pod-b", 30, now=T0 + timedelta(seconds=41))
    taken = await a.get(SCHEDULER, now=T0 + timedelta(seconds=41))
    assert taken["holder"] == "pod-b" and taken["since"] == (T0 + timedelta(seconds=41)).isoformat()
    assert not await a.acquire(SCHEDULER, "pod-a", 30, now=T0 + timedelta(seconds=42))  # it can't take it back
    assert not (await a.get(SCHEDULER, now=T0 + timedelta(seconds=80)))["live"]
    await a.release(SCHEDULER, "pod-a")  # only the holder gives it up
    assert (await a.get(SCHEDULER))["holder"] == "pod-b"
    await b.release(SCHEDULER, "pod-b")
    assert await a.get(SCHEDULER) is None
    assert await a.acquire(SCHEDULER, "pod-a", 30)


async def test_two_processes_racing_for_a_free_lease(pods):
    a, b = pods
    for _ in range(5):
        won = await asyncio.gather(a.acquire(SCHEDULER, "pod-a", 30), b.acquire(SCHEDULER, "pod-b", 30))
        assert sum(won) == 1
        holder = "pod-a" if won[0] else "pod-b"
        await a.release(SCHEDULER, holder)


def counting_loop(name: str, runs: dict[str, int]) -> Loop:
    async def forever() -> None:
        runs[name] = runs.get(name, 0) + 1
        await asyncio.Event().wait()

    return Loop(name, forever)


async def test_the_leader_runs_the_loops_and_a_standby_takes_over(pods):
    a, b = pods
    runs: dict[str, int] = {}
    first = Scheduler(a, "pod-a", [counting_loop("alerts", runs), counting_loop("reports", runs)], role="all")
    second = Scheduler(b, "pod-b", [counting_loop("alerts", runs), counting_loop("reports", runs)], role="scheduler")
    assert await first.tick() and not await second.tick()
    await asyncio.sleep(0)
    assert runs == {"alerts": 1, "reports": 1} and sorted(first.tasks) == ["alerts", "reports"]
    assert first.since is not None and not second.tasks
    assert await first.tick() and runs == {"alerts": 1, "reports": 1}  # renewing starts nothing again
    status = await L.status(type("App", (), {"state": type("S", (), {"background": second, "db": b.db})})())
    assert status == {"leader": False, "holder": "pod-a", "since": status["since"], "live": True,
                      "loops": ["alerts", "reports"], "this": "pod-b", "standby": True}  # fmt: skip
    tasks = list(first.tasks.values())
    await first.stop()  # gives the lease up, so the standby needn't wait for it to run out
    assert all(t.cancelled() for t in tasks) and not first.leader
    assert await second.tick()
    await asyncio.sleep(0)
    assert runs == {"alerts": 2, "reports": 2}
    await second.stop()


async def test_a_leader_that_loses_its_lease_stops_its_loops(pods, monkeypatch):
    a, b = pods
    runs: dict[str, int] = {}
    first = Scheduler(a, "pod-a", [counting_loop("alerts", runs)], role="all")
    assert await first.tick()
    await asyncio.sleep(0)
    later = datetime.now(timezone.utc) + timedelta(seconds=L.TTL + 1)
    assert await b.acquire(SCHEDULER, "pod-b", now=later)  # pod-a was too slow to renew
    task = first.tasks["alerts"]
    assert not await first.tick() and task.cancelled() and not first.tasks

    async def broken(*_args, **_kwargs):
        raise OSError("the database went away")

    await b.release(SCHEDULER, "pod-b")
    assert await first.tick()
    monkeypatch.setattr(a, "acquire", broken)
    assert not await first.tick() and not first.tasks  # it can't tell whether another took over: it stops
    await first.stop()


# ------------------------------------------------------------------ the server's roles
def test_the_server_is_elected_to_run_the_checks(make_client):
    c = make_client()
    background = c.app.state.background
    assert background.leader and background.role == "all"
    assert {"owner-alerts", "crashed-scan-janitor", "scheduler-lease"} <= task_names(c)
    assert "owner-alerts" in background.tasks


def test_a_scheduler_runs_the_checks_and_no_jobs(make_client):
    c = make_client(role="scheduler")
    names = task_names(c)
    assert c.app.state.worker is None and "job-worker" not in names
    assert {"owner-alerts", "crashed-scan-janitor", "owner-config-sync"} <= names


def test_a_web_server_can_leave_the_checks_to_schedulers(make_client):
    c = make_client(role="api", scheduled_checks="false")
    names = task_names(c)
    assert c.app.state.background is None and "scheduler-lease" not in names
    assert not names & {"owner-alerts", "crashed-scan-janitor"} and "job-worker" not in names
    scheduler = make_client(role="scheduler", scheduled_checks="false")  # (a scheduler always stands)
    assert scheduler.app.state.background is not None


def test_a_standby_runs_none_of_the_checks(make_client):
    c = make_client(role="api")
    background = c.app.state.background
    leases = Leases(c.app.state.db)

    async def hand_over() -> None:
        await background.stop()
        assert await leases.acquire(SCHEDULER, "another-pod:1", 60)
        assert not await background.tick()

    c.portal.call(hand_over)
    names = task_names(c)
    assert not names & {"owner-alerts", "crashed-scan-janitor", "monitor-scheduler"}
    assert "scheduler-lease" in names and "owner-config-sync" in names


async def test_argus_scheduler_runs_until_stopped(tmp_path, monkeypatch):
    from argus.core.settings import get_settings
    from argus.jobs.runner import run_scheduler

    monkeypatch.setenv("ARGUS_DATABASE_URL", database_url(tmp_path, "scheduler.db"))
    monkeypatch.setenv("ARGUS_ROLE", "scheduler")
    monkeypatch.setenv("ARGUS_BOOTSTRAP_ADMIN_KEY", "argus_test-admin-key-0123456789abcdefghijklmnopqrstu")
    stop = asyncio.Event()
    asyncio.get_running_loop().call_later(0.5, stop.set)
    try:
        assert await asyncio.wait_for(run_scheduler(stop), 30) == 0
    finally:
        get_settings.cache_clear()


def test_the_console_flag(monkeypatch):
    from argus.cli import console as cli
    from argus.jobs import runner

    seen: list[str] = []

    async def fake() -> int:
        import os

        seen.append(os.environ["ARGUS_ROLE"])
        return 0

    monkeypatch.setattr(runner, "run_scheduler", fake)
    monkeypatch.setattr("sys.argv", ["argus", "--scheduler"])
    monkeypatch.setenv("ARGUS_ROLE", "all")  # (put back as it was after the test)
    with pytest.raises(SystemExit) as stopped:
        cli.cli_entrypoint()
    assert stopped.value.code == 0 and seen == ["scheduler"]


# ------------------------------------------------------------------ the owner console
def test_who_runs_the_checks_in_the_owner_console(console, clock):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    sc = c.get("/api/owner/console/jobs").json()["scheduler"]
    assert sc["leader"] and sc["live"] and sc["holder"] == sc["this"] and "owner-alerts" in sc["loops"]

    def health() -> dict[str, dict]:
        return {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}

    assert health()["Background: Notifications"]["detail"] == "Running"
    background, leases = c.app.state.background, Leases(c.app.state.db)

    async def hand_over(ttl: float) -> None:
        await background.stop()
        assert await leases.acquire(SCHEDULER, "another-pod:1", ttl, info={"loops": ["notification-dispatcher"]})
        assert not await background.tick()

    c.portal.call(lambda: hand_over(60))
    sc = c.get("/api/owner/console/jobs").json()["scheduler"]
    assert (
        not sc["leader"]
        and sc["holder"] == "another-pod:1"
        and sc["standby"]
        and sc["loops"] == ["notification-dispatcher"]
    )
    line = health()["Background: Notifications"]
    assert line["status"] == "ok" and line["detail"] == "Running on another-pod:1"

    async def gone() -> None:
        await leases.release(SCHEDULER, "another-pod:1")
        assert await leases.acquire(SCHEDULER, "another-pod:1", -1)  # ran out: nobody runs the checks

    c.portal.call(gone)
    line = health()["Background: Notifications"]
    assert line["status"] == "error" and "argus --scheduler" in line["fix"]
    assert c.get("/api/owner/console/jobs").json()["scheduler"]["holder"] is None
    assert c.portal.call(background.tick)  # the standby takes over
    assert health()["Background: Notifications"]["detail"] == "Running"
