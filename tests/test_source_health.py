"""1.193.0: each source asked daily about a known public record; quiet or failing twice running is a problem."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import ClassVar

from argus.core.models import Entity, EntityType
from argus.intel import source_health as SH
from argus.modules.base import BaseModule
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import OWNER, clock, console, set_up, sign_in  # noqa: F401 - fixtures

NOON = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


class Finds(BaseModule):
    name = "finds"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]

    async def run(self, entity, session, config):
        yield Entity.create(EntityType.SOCIAL_PROFILE, "https://example.org/jane", depth=1)


class AddsRecords(BaseModule):
    name = "adds_records"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]

    async def run(self, entity, session, config):
        entity.metadata["apps"] = [{"register": "App Store developer"}, {"register": "Google Play developer"}]
        return
        yield


class Silent(BaseModule):
    name = "silent"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]

    async def run(self, entity, session, config):
        return
        yield


class Refused(BaseModule):
    name = "refused"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]

    async def run(self, entity, session, config):
        self.report_error("Example register", "HTTP 403")
        return
        yield


class Crashes(BaseModule):
    name = "crashes"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]

    async def run(self, entity, session, config):
        raise ValueError("unexpected page layout")
        yield  # pragma: no cover


class Slow(BaseModule):
    name = "slow"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]

    async def run(self, entity, session, config):
        await asyncio.sleep(5)
        yield  # pragma: no cover


class NotSetUp(Finds):
    name = "not_set_up"

    @classmethod
    def is_configured(cls) -> bool:
        return False


def probe(records: str | None = None, expect: str = "finds") -> SH.Probe:
    return SH.Probe(EntityType.PERSON, "Public Figure", records=records, expect=expect)


async def test_what_each_source_answered():
    status = {}
    for cls, p in ((Finds, probe()), (AddsRecords, probe("apps")), (Silent, probe()), (Silent, probe(expect="answers")),
                   (Refused, probe()), (Crashes, probe()), (NotSetUp, probe())):  # fmt: skip
        result = await SH.check_source(cls, p, http=None)
        status[(cls.name, p.expect)] = (result["status"], result["found"])
    assert status == {
        ("finds", "finds"): ("working", 1), ("adds_records", "finds"): ("working", 2),
        ("silent", "finds"): ("quiet", 0), ("silent", "answers"): ("working", 0),
        ("refused", "finds"): ("failing", 0), ("crashes", "finds"): ("failing", 0),
        ("not_set_up", "finds"): ("off", 0),
    }  # fmt: skip
    crash = await SH.check_source(Crashes, probe(), http=None)
    assert crash["detail"] == "ValueError: unexpected page layout"

    class RefusedAfterAnswer(Refused):
        async def run(self, entity, session, config):
            self.report_ok()  # the HTTP client counts a 403 as an answer
            self.report_error("Example register", "HTTP 403")
            return
            yield

    assert (await SH.check_source(RefusedAfterAnswer, probe(), http=None))["status"] == "failing"
    refused = await SH.check_source(Refused, probe(), http=None)
    assert refused["detail"] == "Example register: HTTP 403"
    slow = await SH.check_source(Slow, probe(), http=None, timeout=0.05)
    assert slow["status"] == "failing" and slow["detail"].startswith("took longer than")


def use(c, modules: dict[str, type[BaseModule]], probes: dict[str, SH.Probe]) -> SH.SourceHealth:
    health = c.app.state.source_health
    health.probes = probes
    health._classes = lambda: modules  # type: ignore[method-assign]
    return health


def run(c, now):
    return c.portal.call(lambda: c.app.state.source_health.run(now, http=object()))


def wait_for_job(c, job_id, seconds=20.0):
    import time

    until = time.monotonic() + seconds
    while True:
        job = c.get(f"/api/owner/console/jobs/{job_id}").json()
        if job["status"] not in ("queued", "running") or time.monotonic() > until:
            return job
        time.sleep(0.05)


def check(c):
    return c.portal.call(c.app.state.source_health.check)


def test_quiet_twice_running_is_a_problem_and_working_again_clears_it(console, clock):  # noqa: F811
    c = console
    modules: dict[str, type[BaseModule]] = {"finds": Finds, "podcasts": Silent}
    use(c, modules, {"finds": probe(), "podcasts": probe("podcasts")})
    assert check(c) is None  # before the first check: nothing to say
    run(c, NOON)
    first = check(c)
    assert first["status"] == "warn" and "podcasts (quiet)" in first["detail"]
    run(c, NOON + timedelta(days=1))
    second = check(c)
    assert second["status"] == "error" and second["detail"].startswith("podcasts (quiet for 2 checks")
    state = c.portal.call(c.app.state.source_health.state)
    assert state["sources"]["podcasts"]["since"] == NOON.isoformat()
    assert state["sources"]["finds"]["last_ok_at"] == (NOON + timedelta(days=1)).isoformat()
    modules["podcasts"] = AddsRecords
    use(c, modules, {"finds": probe(), "podcasts": probe("apps")})
    run(c, NOON + timedelta(days=2))
    assert check(c) == {"name": "Data sources", "status": "ok", "detail": "2 sources answered their daily check",
                        "fix": ""}  # fmt: skip


def test_due_once_a_day_and_off_at_zero(console, monkeypatch):  # noqa: F811
    c = console
    use(c, {"finds": Finds}, {"finds": probe()})
    health = c.app.state.source_health
    assert c.portal.call(health.due, NOON)
    run(c, NOON)
    assert not c.portal.call(health.due, NOON + timedelta(hours=23))
    assert c.portal.call(health.due, NOON + timedelta(hours=24))
    monkeypatch.setattr(c.app.state.settings, "source_health_hours", 0)
    assert not c.portal.call(health.due, NOON + timedelta(days=9))
    assert check(c)["status"] == "off"


def test_in_the_owner_console(console, clock):  # noqa: F811
    c = console
    use(c, {"finds": Finds, "refused": Refused, "not_set_up": NotSetUp},
        {"finds": probe(), "refused": probe(), "not_set_up": probe()})  # fmt: skip
    secret, _ = set_up(c, clock)
    c.post("/api/owner/logout")
    assert c.get("/api/owner/console/sources/health").status_code == 401  # the owner's session only
    assert c.post("/api/owner/console/sources/health/check").status_code == 401
    sign_in(c, clock, secret)
    assert c.get("/api/owner/console/sources/health").json()["sources"] == []
    asked = c.post("/api/owner/console/sources/health/check")
    assert asked.status_code == 202  # 1.201.0: a queued job, run by the worker
    job = wait_for_job(c, asked.json()["job"]["id"])
    assert job["status"] == "done" and job["result"] == {"checked": 3, "failing": 1, "working": 1}
    rows = c.get("/api/owner/console/sources/health").json()["sources"]
    assert [(r["name"], r["status"]) for r in rows] == [
        ("refused", "failing"),
        ("finds", "working"),
        ("not_set_up", "off"),
    ]  # worst first
    assert rows[0]["probe"] == "Public Figure" and rows[0]["streak"] == 1
    assert c.post("/api/owner/console/sources/health/check").status_code == 429  # not again within 5 minutes
    overview = c.get("/api/owner/console/overview").json()
    [line] = [h for h in overview["health"] if h["name"] == "Data sources"]
    assert line["status"] == "warn" and "refused (failing)" in line["detail"]
    events = c.get("/api/owner/console/activity", params={"action": "owner.source_health_check"}).json()["events"]
    assert len(events) == 1


def test_probes_name_only_public_figures_and_skip_paid_lookups():
    from argus.modules import ALL_MODULE_CLASSES

    names = {c.name for c in ALL_MODULE_CLASSES}
    assert set(SH.PROBES) <= names and "people_data" not in SH.PROBES
    assert all(p.expect in ("finds", "answers") for p in SH.PROBES.values())
