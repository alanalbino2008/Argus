"""Scheduled work follows the workspace's plan (1.144.0): scans, watches and scheduled reports run only while a
plan that includes monitoring is live and the workspace isn't closing. The schedules are kept, and run again as
soon as a plan allows them."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from argus.accounts import features, hosted
from argus.core.models import ScanConfig
from tests.test_accounts_signin import clock  # noqa: F401 - the authenticator's clock
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_hosted_plans import (  # noqa: F401
    MON,
    _pay,
    charging,
    server,
    sign_up,
    stripe_fake,
)


def _workspace(b):
    return b.get("/api/me").json()["workspaces"][0]["id"]


def _allowed(server, ws):  # noqa: F811
    hosted.forget()
    return server.portal.call(hosted.runs_scheduled, server.app.state, ws)


def _expire(server, ws):  # noqa: F811
    async def go():
        billing = await server.app.state.workspace_billing.get(ws)
        await server.app.state.subscribers.update(billing["account_id"],
                                                  valid_until=datetime.now(timezone.utc) - timedelta(days=1))  # fmt: skip

    server.portal.call(go)


def _renew(server, ws):  # noqa: F811
    async def go():
        billing = await server.app.state.workspace_billing.get(ws)
        await server.app.state.subscribers.update(billing["account_id"],
                                                  valid_until=datetime.now(timezone.utc) + timedelta(days=10))  # fmt: skip

    server.portal.call(go)


def test_which_workspaces_may_run_scheduled_work(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    ws = _workspace(b)
    assert _allowed(server, ws) is False  # no plan chosen yet
    b.post("/api/plan/trial")
    assert _allowed(server, ws) is True  # the trial includes monitoring
    _expire(server, ws)
    assert _allowed(server, ws) is False  # ended
    _renew(server, ws)
    assert _allowed(server, ws) is True

    async def closing():
        await server.app.state.workspaces.mark_closing(ws, "sam@example.test", datetime.now(timezone.utc))

    server.portal.call(closing)
    assert _allowed(server, ws) is False  # closing

    assert _allowed(server, None) is True  # work that belongs to no workspace
    charging(server, on=False)
    assert _allowed(server, ws) is True  # a server that doesn't charge: everything runs


def test_a_plan_without_monitoring_runs_no_scheduled_work(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    ws = _workspace(b)
    _pay(server, b, "personal", "price_personal")
    assert b.get("/api/plan").json()["plan"] == "personal"
    assert _allowed(server, ws) is False
    refused = b.post("/api/fingerprint-watches", json={"name": "x", "engine": "shodan", "query": "ssl:x"})
    assert refused.status_code == 403 and refused.headers["X-Argus-Plan"] == "upgrade"


def test_the_owners_own_workspaces_always_run(server, clock):  # noqa: F811
    charging(server)

    async def owners():
        return (await server.app.state.workspaces.create("Owner's", created_by="owner@example.test"))["id"]

    assert _allowed(server, server.portal.call(owners)) is True  # no billing record: never charged


def test_the_scan_scheduler_waits_for_a_plan_and_keeps_the_monitor(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    ws = _workspace(b)
    b.post("/api/plan/trial")
    made = b.post("/api/monitors", json=MON)
    assert made.status_code in (200, 201), made.text
    scheduler = server.app.state.scheduler
    launched: list[str] = []

    async def launch(config: ScanConfig, by, purpose, monitor_id, workspace_id):
        launched.append(workspace_id)
        return f"inv_{len(launched)}"

    scheduler.launch = launch
    _expire(server, ws)
    hosted.forget()
    assert server.portal.call(scheduler.tick) == [] and launched == []
    due = server.portal.call(server.app.state.monitors.due)
    assert [m["id"] for m in due] == [made.json()["id"]]  # still there, still due: nothing was lost

    _renew(server, ws)
    hosted.forget()
    assert server.portal.call(scheduler.tick) == ["inv_1"] and launched == [ws]


def test_every_scheduled_job_checks_the_plan(server):  # noqa: F811
    from argus.accounts.hosted import runs_scheduled

    state = server.app.state
    jobs = [state.scheduler, state.report_scheduler, state.exposure_monitor, state.fingerprint_watcher,
            state.brand_watcher, state.account_watcher]  # fmt: skip
    for job in jobs:
        assert job.plan_allows is not None and job.plan_allows.func is runs_scheduled, type(job).__name__


def test_watches_need_monitoring(server):  # noqa: F811
    for path in ("/api/fingerprint-watches", "/api/fingerprint-watches/fw_1", "/api/fingerprint-watches/fw_1/run",
                 "/api/brand-watches", "/api/brand-watches/bw_1", "/api/brand-watches/bw_1/run",
                 "/api/cases/c1/subjects/s1/watch", "/api/monitors"):  # fmt: skip
        assert features.needed(path) == "monitoring", path
    # working on what a watch already found stays open to every plan
    assert features.needed("/api/brand-watches/bw_1/takedowns") is None
    assert features.needed("/api/brand-watches/bw_1/lookalikes/x.com/case") is None
