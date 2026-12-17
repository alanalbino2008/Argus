"""Cost per search (1.221.0): what each scan cost, kept per scan and compared period on period."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from argus.collect import local
from argus.core import costs
from argus.core.engine import ArgusEngine
from argus.core.events import EventBus
from argus.core.models import Entity, EntityType, Investigation, InvestigationStatus, ScanConfig
from argus.intel import paid_lookups
from argus.modules.base import BaseModule
from argus.observability import metrics
from argus.storage.cost_repo import report
from argus.storage.db import SearchCostRow
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures


class Ledger:
    """A paid-lookup ledger that allows everything (the real one is tested in test_paid_source_limits)."""

    def __init__(self):
        self.n = 0

    async def reserve(self, workspace, provider, limit):
        self.n += 1
        return f"r{self.n}"

    async def settle(self, reservation, *, charged):
        return None


class CostlyModule(BaseModule):
    """Asks two copies (one answers, one has nothing) and two paid lookups (one charged, one not)."""

    name = "costly"
    supported_entity_types = [EntityType.DOMAIN]

    async def run(self, entity, session, config):
        local.answered("companies_house", "local")
        local.answered("gleif", "api")
        charged = await paid_lookups.reserve("serper", 0)
        await paid_lookups.settle(charged, charged=True)
        refused = await paid_lookups.reserve("people_data", 0)
        await paid_lookups.settle(refused, charged=False)
        yield Entity.create(EntityType.SUBDOMAIN, f"www.{entity.value}", source_module=self.name, depth=1)


def test_nothing_is_counted_outside_a_scan():
    assert costs.current.get() is None
    costs.answered("gleif", "local")  # no ledger: ignored, no error
    ledger = costs.SearchCost()
    token = costs.current.set(ledger)
    try:
        costs.answered("gleif", "local")
        costs.answered("gleif", "none")  # a gazetteer miss: neither local nor live
        costs.reserved("x", "serper")
        costs.settled("x", charged=True)
        costs.settled("unknown", charged=True)
    finally:
        costs.current.reset(token)
    assert ledger.as_dict() == {"local": {"gleif": 1}, "api": {}, "paid": {"serper": 1}}


async def test_the_engine_counts_what_a_scan_cost():
    ledger = Ledger()
    paid_lookups.bind(ledger)
    before = metrics.SEARCH_LOOKUPS.labels(source="serper", answered_by="paid")._value.get()
    try:
        config = ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=1)
        engine = ArgusEngine(config, bus=EventBus(), modules={"costly": CostlyModule()})
        await engine.start()
    finally:
        paid_lookups.unbind(ledger)
    cost = engine.investigation.http_stats["cost"]
    assert cost == {"local": {"companies_house": 1}, "api": {"gleif": 1}, "paid": {"serper": 1}}
    assert metrics.SEARCH_LOOKUPS.labels(source="serper", answered_by="paid")._value.get() == before + 1


def _scan(i: int, when: datetime, *, requests: int, paid: int = 0, local_n: int = 0, api: int = 0,
          ws: str = "ws_default", kind: EntityType = EntityType.DOMAIN) -> Investigation:  # fmt: skip
    inv = Investigation(id=f"inv_{i}", name=str(i), status=InvestigationStatus.COMPLETED, workspace_id=ws,
                        config=ScanConfig(target=f"t{i}.example", target_type=kind))  # fmt: skip
    inv.created_at, inv.completed_at = when - timedelta(seconds=30), when
    inv.http_stats = {"requests": requests, "retries": 1, "throttled": 0,
                      "cost": {"local": {"companies_house": local_n} if local_n else {},
                               "api": {"companies_house": api} if api else {},
                               "paid": {"serper": paid} if paid else {}}}  # fmt: skip
    return inv


@pytest.fixture
def client(make_client):
    return make_client(monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false")


def test_cost_per_search_this_period_against_the_last(client):
    repo, db = client.app.state.repo, client.app.state.db
    now = datetime.now(UTC)
    old = [_scan(i, now - timedelta(days=40), requests=100, paid=2, api=4) for i in range(4)]
    new = [_scan(10 + i, now - timedelta(days=2), requests=60, paid=1, local_n=3, api=1) for i in range(4)]
    other = _scan(99, now - timedelta(days=1), requests=500, ws="ws_other")
    running = _scan(98, now, requests=1)
    running.status = InvestigationStatus.RUNNING
    before_costs = Investigation(id="inv_old", name="old", status=InvestigationStatus.COMPLETED,
                                 config=ScanConfig(target="x.example", target_type=EntityType.DOMAIN))  # fmt: skip

    async def save() -> None:
        for inv in [*old, *new, other, running, before_costs]:
            await repo.save_investigation(inv)
        await repo.save_investigation(new[0])  # saved again: still one row

    client.portal.call(save)

    async def ids() -> set[str]:
        async with db.session() as s:
            return set((await s.execute(select(SearchCostRow.investigation_id))).scalars())

    # Only finished scans that were counted; a running one and one from before 1.221.0 have no row.
    assert client.portal.call(ids) == {*(i.id for i in old), *(i.id for i in new), "inv_99"}

    mine = client.portal.call(lambda: report(db, days=30, workspace_id="ws_default"))
    assert mine["current"]["searches"] == 4 and mine["previous"]["searches"] == 4
    assert mine["current"]["requests_per_search"] == 60.0 and mine["previous"]["requests_per_search"] == 100.0
    assert mine["change"] == {"requests_per_search": -0.4, "paid_per_search": -0.5}
    assert mine["current"]["local_share"] == 0.75 and mine["previous"]["local_share"] == 0.0
    assert mine["by_source"] == {"local": {"companies_house": 12}, "api": {"companies_house": 4},
                                 "paid": {"serper": 4}}  # fmt: skip
    assert mine["by_type"]["domain"]["searches"] == 4 and len(mine["daily"]) == 1
    assert mine["current"]["seconds_per_search"] == 30.0
    everyone = client.portal.call(lambda: report(db, days=30))
    assert everyone["current"]["searches"] == 5  # every workspace

    r = client.get("/api/v2/costs", params={"days": 30})
    assert r.status_code == 200, r.text
    assert r.json()["current"]["searches"] == 4  # the caller's workspace only
    assert client.get("/api/v2").json()["resources"]["costs"] == "/api/v2/costs"


def test_the_owner_sees_every_workspace(console, clock):  # noqa: F811
    client = console
    secret, _ = set_up(client, clock)
    sign_in(client, clock, secret)
    repo = client.app.state.repo
    now = datetime.now(UTC)
    client.portal.call(lambda: repo.save_investigation(_scan(1, now - timedelta(hours=1), requests=42, ws="ws_a")))
    client.portal.call(lambda: repo.save_investigation(_scan(2, now - timedelta(hours=2), requests=58, ws="ws_b")))
    r = client.get("/api/owner/console/costs", params={"days": 7})
    assert r.status_code == 200, r.text
    assert r.json()["current"]["searches"] == 2 and r.json()["current"]["requests_per_search"] == 50.0
