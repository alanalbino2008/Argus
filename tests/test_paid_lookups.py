"""1.195.0: a monthly limit on People Data Labs lookups for each workspace, and the month's usage for the owner."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import SecretStr

from argus.core.engine import ArgusEngine
from argus.core.events import EventBus
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.runctx import ModuleRunReport, current_run, current_workspace
from argus.core.settings import get_settings
from argus.intel import paid_lookups
from argus.modules.base import BaseModule
from argus.modules.identity.people_data import PeopleDataModule
from argus.storage.db import Database
from argus.storage.migrate import upgrade_database
from argus.storage.paid_lookup_repo import PaidLookupRepository
from tests.conftest import database_url
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_modules_offline import FakeResponse, FakeSession
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
async def ledger(tmp_path):
    db = Database(database_url(tmp_path, "paid.db"))
    await upgrade_database(db)
    yield PaidLookupRepository(db)
    await db.dispose()


async def test_the_limit_counts_charged_and_in_progress_lookups_this_month(ledger):
    first = await ledger.reserve("ws_a", "people_data", 2, NOW)
    second = await ledger.reserve("ws_a", "people_data", 2, NOW)
    assert first and second
    assert await ledger.reserve("ws_a", "people_data", 2, NOW) is None  # both still in progress: the limit holds
    await ledger.settle(second, charged=False)  # no match: not charged, and no longer counted
    third = await ledger.reserve("ws_a", "people_data", 2, NOW)
    assert third and await ledger.reserve("ws_a", "people_data", 2, NOW) is None
    assert await ledger.reserve("ws_b", "people_data", 2, NOW)  # another workspace has its own
    await ledger.settle(first, charged=True)
    await ledger.settle(third, charged=True)
    next_month = NOW.replace(day=1) + timedelta(days=32)
    assert await ledger.reserve("ws_a", "people_data", 2, next_month)  # a new month
    assert await ledger.reserve("ws_a", "people_data", 0, NOW)  # 0: no limit
    month = await ledger.month("people_data", NOW)
    assert month["total"] == 2 and month["workspaces"] == [{"workspace_id": "ws_a", "lookups": 2}]


async def test_a_reservation_never_settled_stops_counting_after_an_hour(ledger):
    assert await ledger.reserve("ws_a", "people_data", 1, NOW)  # the server stopped before settling it
    assert await ledger.reserve("ws_a", "people_data", 1, NOW + timedelta(minutes=30)) is None
    assert await ledger.reserve("ws_a", "people_data", 1, NOW + timedelta(hours=2))


class Ledger:
    """Records what the module reserved and settled."""

    def __init__(self, allow: bool = True):
        self.allow, self.reserved, self.settled = allow, [], []

    async def reserve(self, workspace: str, provider: str, limit: int) -> str | None:
        self.reserved.append((workspace, provider, limit))
        return "pl_1" if self.allow else None

    async def settle(self, reservation: str, *, charged: bool) -> None:
        self.settled.append((reservation, charged))


@pytest.fixture
def pdl(monkeypatch):
    monkeypatch.setattr(get_settings(), "pdl_api_key", SecretStr("pdl-test-key-0123456789"))
    monkeypatch.setattr(get_settings(), "pdl_monthly_lookups", 25)
    yield
    paid_lookups.bind(None)


async def ask(session: FakeSession, workspace: str = "ws_team") -> tuple[Entity, ModuleRunReport]:
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    cfg = ScanConfig(target=person.value, target_type=person.type, hints={"people_data_basis": "fraud"})
    report = ModuleRunReport("people_data", person.value)
    tokens = current_run.set(report), current_workspace.set(workspace)
    try:
        assert [x async for x in PeopleDataModule().run(person, session, cfg)] == []
    finally:
        current_run.reset(tokens[0])
        current_workspace.reset(tokens[1])
    return person, report


async def test_matches_are_counted_for_the_workspace_and_misses_are_not(pdl):
    ledger = Ledger()
    paid_lookups.bind(ledger)
    match = {"likelihood": 8, "data": {"full_name": "jane doe", "location_locality": "akron"}}
    person, _ = await ask(FakeSession({r"peopledatalabs": FakeResponse(200, match)}))
    assert person.metadata["people_data"][0]["town"] == "Akron"
    assert ledger.reserved == [("ws_team", "people_data", 25)] and ledger.settled == [("pl_1", True)]
    await ask(FakeSession({r"peopledatalabs": FakeResponse(404, {"error": "no match"})}))
    await ask(FakeSession({r"peopledatalabs": FakeResponse(402, {"error": "out of credits"})}))
    assert ledger.settled[1:] == [("pl_1", False), ("pl_1", False)]  # no match, or refused: not charged


async def test_a_workspace_over_its_limit_is_not_asked(pdl):
    paid_lookups.bind(Ledger(allow=False))
    session = FakeSession({r"peopledatalabs": FakeResponse(200, {"likelihood": 9, "data": {"full_name": "x"}})})
    person, report = await ask(session)
    assert session.requested == [] and "people_data" not in person.metadata
    assert report.errors == ["People Data Labs: not asked: this workspace has used its 25 lookups for this month"]


async def test_outside_a_server_nothing_is_counted(pdl):
    paid_lookups.bind(None)
    match = {"likelihood": 8, "data": {"full_name": "jane doe"}}
    person, _ = await ask(FakeSession({r"peopledatalabs": FakeResponse(200, match)}))
    assert person.metadata["people_data"]


class SeesWorkspace(BaseModule):
    name = "sees_workspace"
    supported_entity_types = [EntityType.DOMAIN]
    seen: list[Any] = []

    async def run(self, entity, session, config):
        SeesWorkspace.seen.append(current_workspace.get())
        return
        yield  # pragma: no cover


async def test_the_engine_tells_modules_its_workspace():
    config = ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=0)
    engine = ArgusEngine(config, bus=EventBus(), modules={"sees_workspace": SeesWorkspace()})
    engine.investigation.workspace_id = "ws_customer"
    await engine.start()
    assert SeesWorkspace.seen == ["ws_customer"]


def test_the_month_in_the_owner_console(console, clock, monkeypatch):  # noqa: F811
    c = console
    monkeypatch.setattr(c.app.state.settings, "pdl_api_key", SecretStr("pdl-test-key-0123456789"))
    monkeypatch.setattr(c.app.state.settings, "pdl_monthly_lookups", 3)
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)

    async def charge(n: int) -> None:
        for _ in range(n):
            await c.app.state.paid_lookups.settle(await c.app.state.paid_lookups.reserve("ws_default", "people_data", 3),
                                                  charged=True)  # fmt: skip

    c.portal.call(charge, 3)
    usage = c.get("/api/owner/console/sources/usage").json()["people_data"]
    assert (usage["total"], usage["limit"], usage["configured"]) == (3, 3, True)
    assert usage["workspaces"][0]["workspace_id"] == "ws_default" and usage["workspaces"][0]["lookups"] == 3
    assert c.portal.call(c.app.state.paid_lookups.reserve, "ws_default", "people_data", 3) is None


class Broken(Ledger):
    async def reserve(self, workspace: str, provider: str, limit: int) -> str | None:
        raise ConnectionError("database closed")


async def test_a_limit_that_cannot_be_checked_is_not_risked(pdl):
    paid_lookups.bind(Broken())
    session = FakeSession({r"peopledatalabs": FakeResponse(200, {"likelihood": 9, "data": {"full_name": "x"}})})
    person, report = await ask(session)
    assert session.requested == [] and "people_data" not in person.metadata
    assert report.errors == ["People Data Labs: not asked: the monthly limit could not be checked (ConnectionError)"]


def test_a_stopped_server_leaves_nothing_bound(tmp_path, monkeypatch):
    """A server's ledger goes with its database: nothing later is counted against a closed one."""
    from fastapi.testclient import TestClient

    from argus.api import server

    monkeypatch.setenv("ARGUS_DATABASE_URL", database_url(tmp_path, "stop.db"))
    monkeypatch.setenv("ARGUS_EXPOSURE_MONITORING_ENABLED", "false")
    monkeypatch.setenv("ARGUS_MONITORS_ENABLED", "false")
    get_settings.cache_clear()
    try:
        with TestClient(server.app) as c:
            ledger = c.app.state.paid_lookups
            assert paid_lookups._ledger is ledger
            paid_lookups.unbind(object())  # another server's: this one's stays
            assert paid_lookups._ledger is ledger
        assert paid_lookups._ledger is None
    finally:
        get_settings.cache_clear()
