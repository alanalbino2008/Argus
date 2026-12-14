"""1.199.0: a source failing its health check twice running is skipped in scans until a check passes."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar

import pytest

from argus.core.engine import ArgusEngine
from argus.core.events import EventBus
from argus.core.models import EntityType, ScanConfig
from argus.intel import source_health as SH
from argus.modules.base import BaseModule
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures
from tests.test_source_health import NOON, Crashes, Finds, Silent, check, probe, run, use


@pytest.fixture(autouse=True)
def nothing_paused():
    SH.set_paused({})
    yield
    SH.set_paused({})


def test_failing_twice_pauses_and_a_passing_check_an_hour_later_resumes(console):  # noqa: F811
    c = console
    modules: dict[str, type[BaseModule]] = {"finds": Finds, "podcasts": Silent, "patents": Crashes}
    use(c, modules, {"finds": probe(), "podcasts": probe(), "patents": probe()})
    health = c.app.state.source_health
    run(c, NOON)
    assert SH.paused() == {}  # once is not enough: a site can be down for an hour
    run(c, NOON + timedelta(days=1))
    assert set(SH.paused()) == {"patents"}  # failing twice; quiet twice is a problem but still answers
    assert SH.paused()["patents"]["detail"] == "ValueError: unexpected page layout"
    assert "patents (failing for 2 checks, paused in scans" in check(c)["detail"]
    later = NOON + timedelta(days=1, minutes=59)
    assert c.portal.call(health.recheck_due, later) == set()
    assert c.portal.call(health.recheck_due, later + timedelta(minutes=1)) == {"patents"}
    modules["patents"] = Finds  # the site is back
    c.portal.call(lambda: health.run(later + timedelta(minutes=1), http=object(), only={"patents"}))
    assert SH.paused() == {}
    state = c.portal.call(health.state)
    assert state["last_run"] == (NOON + timedelta(days=1)).isoformat()  # the daily check is still due tomorrow
    assert state["sources"]["podcasts"]["checked_at"] == (NOON + timedelta(days=1)).isoformat()  # not re-asked


def test_another_replica_takes_up_the_pause_and_pausing_can_be_turned_off(console, monkeypatch):  # noqa: F811
    c = console
    use(c, {"patents": Crashes}, {"patents": probe()})
    run(c, NOON)
    run(c, NOON + timedelta(days=1))
    SH.set_paused({})  # as a replica that did not run the check
    c.portal.call(c.app.state.source_health.refresh)
    assert set(SH.paused()) == {"patents"}
    monkeypatch.setattr(c.app.state.settings, "source_health_pause", False)
    c.portal.call(c.app.state.source_health.refresh)
    assert SH.paused() == {}


def test_the_owner_sees_which_are_paused(console, clock):  # noqa: F811
    c = console
    use(c, {"patents": Crashes, "finds": Finds}, {"patents": probe(), "finds": probe()})
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    run(c, NOON)
    run(c, NOON + timedelta(days=1))
    health = c.get("/api/owner/console/sources/health").json()
    assert health["pausing"] is True
    assert {r["name"]: r["paused"] for r in health["sources"]} == {"patents": True, "finds": False}


class Ran(BaseModule):
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.DOMAIN]
    ran: ClassVar[list[str]] = []

    async def run(self, entity: Any, session: Any, config: Any):
        Ran.ran.append(self.name)
        return
        yield  # pragma: no cover


class Healthy(Ran):
    name = "healthy"


class Broken(Ran):
    name = "patents_trademarks"


async def test_scans_skip_a_paused_source_and_say_so():
    Ran.ran = []
    SH.set_paused({"patents_trademarks": {"since": NOON.isoformat(), "detail": "HTTP 500"}})
    config = ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=0)
    engine = ArgusEngine(config, bus=EventBus(), modules={"healthy": Healthy(), "patents_trademarks": Broken()})
    await engine.start()
    assert Ran.ran == ["healthy"]
    assert engine.investigation.warnings == [
        "Module patents_trademarks was skipped: it has failed its health check twice running (HTTP 500); it is back "
        "as soon as a check passes"
    ]
    asked = ScanConfig(target="example.com", target_type=EntityType.DOMAIN, max_depth=0,
                       enabled_modules=["patents_trademarks"])  # fmt: skip
    engine = ArgusEngine(asked, bus=EventBus(), modules={"healthy": Healthy(), "patents_trademarks": Broken()})
    await engine.start()  # asked for by name: run anyway
    assert Ran.ran == ["healthy", "patents_trademarks"]


def test_a_stopped_server_pauses_nothing(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from argus.api import server
    from argus.core.settings import get_settings
    from tests.conftest import database_url

    monkeypatch.setenv("ARGUS_DATABASE_URL", database_url(tmp_path, "pause.db"))
    monkeypatch.setenv("ARGUS_EXPOSURE_MONITORING_ENABLED", "false")
    monkeypatch.setenv("ARGUS_MONITORS_ENABLED", "false")
    get_settings.cache_clear()
    try:
        with TestClient(server.app):
            SH.set_paused({"podcasts": {"since": "", "detail": "x"}})
        assert SH.paused() == {}
    finally:
        get_settings.cache_clear()
