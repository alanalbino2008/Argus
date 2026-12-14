"""1.198.0: every source that charges per request is counted against the workspace's monthly limit for it."""

from __future__ import annotations

import pytest
from pydantic import SecretStr

from argus.accounts import web_search
from argus.accounts.connectors import ConnectError, call_source
from argus.core import runtime_config
from argus.core.runctx import ModuleRunReport, current_run, current_workspace
from argus.core.settings import Settings, get_settings
from argus.intel import paid_lookups
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_modules_offline import FakeResponse, FakeSession
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures
from tests.test_paid_lookups import Broken, Ledger

BRAVE = {"web": {"results": [{"url": "https://brave.example/a", "title": "A", "description": "a"}]}}
SERPAPI = {"organic_results": [{"link": "https://serpapi.example/b", "title": "B", "snippet": "b"}]}


class Limited(Ledger):
    """Refuses one provider, as a workspace that has used its month's requests for it."""

    def __init__(self, refuse: str):
        super().__init__()
        self.refuse = refuse

    async def reserve(self, workspace: str, provider: str, limit: int) -> str | None:
        self.reserved.append((workspace, provider, limit))
        return None if provider == self.refuse else f"pl_{provider}"


@pytest.fixture
def limits(monkeypatch):
    monkeypatch.setattr(get_settings(), "serpapi_monthly_searches", 500)
    monkeypatch.setattr(get_settings(), "brave_monthly_searches", 2000)
    token = current_workspace.set("ws_team")
    yield
    current_workspace.reset(token)
    paid_lookups.bind(None)


def routes() -> FakeSession:
    return FakeSession(
        {r"api\.search\.brave\.com": FakeResponse(200, BRAVE), r"serpapi\.com": FakeResponse(200, SERPAPI)}
    )


async def test_each_engine_asked_is_counted_once_for_the_workspace(limits):
    ledger = Ledger()
    paid_lookups.bind(ledger)
    keys = {"web_search": "brave-key", "serper": "", "serpapi": "serpapi-key"}
    found = await web_search.search(routes(), "jane doe", keys, "google")
    assert {r["url"] for r in found["web"]["results"]} == {"https://brave.example/a", "https://serpapi.example/b"}
    assert sorted(ledger.reserved) == [("ws_team", "serpapi", 500), ("ws_team", "web_search", 2000)]
    assert ledger.settled == [("pl_1", True), ("pl_1", True)]


async def test_a_source_over_its_limit_is_not_asked_and_the_others_still_are(limits):
    paid_lookups.bind(Limited("serpapi"))
    session, report = routes(), ModuleRunReport("web_mentions", "jane doe")
    token = current_run.set(report)
    try:
        found = await web_search.search(session, "jane doe", {"web_search": "b", "serpapi": "s"}, "google")
    finally:
        current_run.reset(token)
    assert [r["url"] for r in found["web"]["results"]] == ["https://brave.example/a"]
    assert not any("serpapi" in url for url in session.requested)
    assert report.errors == ["web search (google): SerpApi: not asked, this workspace has used its 500 searches "
                             "for this month"]  # fmt: skip
    paid_lookups.bind(Limited("web_search"))
    with pytest.raises(ConnectError) as refused:
        await web_search.search(routes(), "jane doe", {"web_search": "b"}, "google")
    assert refused.value.status == 402  # as when the account has no credits: the module stops searching


async def test_refused_or_failed_requests_are_not_counted(limits):
    ledger = Ledger()
    paid_lookups.bind(ledger)
    with pytest.raises(ConnectError):
        await call_source(FakeSession({r"serpapi": FakeResponse(401, {})}), "serpapi", "google", {"q": "x"}, "k")
    with pytest.raises(ConnectError):
        await call_source(FakeSession({r"serpapi": FakeResponse(500, {})}), "serpapi", "google", {"q": "x"}, "k")
    assert ledger.settled == [("pl_1", False), ("pl_1", False)]


async def test_free_sources_are_not_counted_and_an_unchecked_limit_is_not_risked(limits):
    ledger = Ledger()
    paid_lookups.bind(ledger)
    ok = FakeSession({r"company-information": FakeResponse(200, {"company_name": "ACME LTD"})})
    assert (await call_source(ok, "companies_house", "company", {"number": "01234567"}, "k"))["company_name"]
    assert ledger.reserved == []
    paid_lookups.bind(Broken())
    session = routes()
    with pytest.raises(ConnectError) as exc:
        await call_source(session, "serpapi", "google", {"q": "x"}, "k")
    assert exc.value.status == 503 and "could not be checked" in exc.value.detail and session.requested == []


def test_every_counted_source_has_a_limit_setting():
    fields = Settings.model_fields
    configurable = {s.name for s in runtime_config.FIELDS}
    for provider, setting in paid_lookups.LIMITS.items():
        assert setting in fields and setting in configurable, provider
        assert paid_lookups.KEYS[provider] in fields and provider in paid_lookups.NAMES


def test_the_owner_sees_every_paid_source(console, clock, monkeypatch):  # noqa: F811
    c = console
    monkeypatch.setattr(c.app.state.settings, "serpapi_api_key", SecretStr("serpapi-test-key-0123456789"))
    monkeypatch.setattr(c.app.state.settings, "serpapi_monthly_searches", 2)
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)

    async def charge(provider: str, n: int) -> None:
        for _ in range(n):
            ledger = c.app.state.paid_lookups
            await ledger.settle(await ledger.reserve("ws_default", provider, 0), charged=True)

    c.portal.call(charge, "serpapi", 2)
    c.portal.call(charge, "tineye", 1)  # used this month, though its key has since been removed
    usage = c.get("/api/owner/console/sources/usage").json()
    by = {s["provider"]: s for s in usage["sources"]}
    assert set(by) == {"serpapi", "tineye"} and "people_data" in usage  # the 1.195.0 shape is kept
    assert (by["serpapi"]["total"], by["serpapi"]["limit"], by["serpapi"]["configured"]) == (2, 2, True)
    assert by["tineye"]["configured"] is False and by["serpapi"]["workspaces"][0]["lookups"] == 2
