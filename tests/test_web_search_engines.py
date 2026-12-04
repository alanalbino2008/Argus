"""Every web search on every search engine with a key (1.151.0): Brave, Google (Serper or SerpApi), Bing,
DuckDuckGo and Yandex, asked at once and merged."""

from __future__ import annotations

import re

import pytest

from argus.accounts import web_search as W
from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.modules.identity.person_dorks import PersonDorksModule
from tests.test_modules_offline import FakeResponse, _Ctx

BRAVE = {"web": {"results": [
    {"url": "https://www.linkedin.com/in/jane-example-123", "title": "Jane Example - Royal Mail | LinkedIn",
     "description": "Royal Mail"},
    {"url": "https://brave-only.example/jane-example", "title": "Jane Example", "description": "Brave only"},
]}}  # fmt: skip
SERPER = {"organic": [
    {"link": "https://linkedin.com/in/jane-example-123/", "title": "Jane Example | LinkedIn",
     "snippet": "Postal worker at Royal Mail, Hemel Hempstead. Education: West Herts College"},
    {"link": "https://google-only.example/jane-example", "title": "Jane Example wins award", "snippet": "Jane Example"},
]}  # fmt: skip
BING = {"organic_results": [{"link": "https://bing-only.example/p/jane-example", "title": "Jane Example",
                             "snippet": "Jane Example, Hemel Hempstead"}]}  # fmt: skip


class Engines:
    """Answers like each search engine's API, and records what was asked of which."""

    def __init__(self, answers):
        self.answers = answers
        self.calls: list[tuple[str, str, dict]] = []

    def _answer(self, method, url, kwargs):
        self.calls.append((method, url, kwargs))
        for pattern, answer in self.answers.items():
            if re.search(pattern, url + " " + str(kwargs.get("params", {}).get("engine", ""))):
                return _Ctx(answer if isinstance(answer, FakeResponse) else FakeResponse(200, answer))
        return _Ctx(FakeResponse(404, "not found"))

    def get(self, url, **kwargs):
        return self._answer("GET", url, kwargs)

    def post(self, url, **kwargs):
        return self._answer("POST", url, kwargs)


@pytest.fixture
def keys(monkeypatch):
    def use(**values):
        for name, value in values.items():
            monkeypatch.setenv(f"ARGUS_{name.upper()}", value)
        get_settings.cache_clear()

    for name in ("WEB_SEARCH_API_KEY", "SERPER_API_KEY", "SERPAPI_API_KEY", "SERPAPI_ENGINES"):
        monkeypatch.delenv(f"ARGUS_{name}", raising=False)
    get_settings.cache_clear()
    yield use
    get_settings.cache_clear()


def test_the_engines_follow_the_keys_set():
    assert W.engines({}) == []
    assert [e.name for e in W.engines({"web_search": "k"})] == ["brave"]
    both = W.engines({"web_search": "k", "serper": "k", "serpapi": "k"}, "google, bing, duckduckgo, yandex, evil")
    assert [(e.name, e.provider) for e in both] == [("brave", "web_search"), ("google", "serper"),
                                                    ("bing", "serpapi"), ("duckduckgo", "serpapi"),
                                                    ("yandex", "serpapi")]  # fmt: skip
    assert next(e for e in both if e.name == "yandex").param == "text"  # Yandex's own parameter name
    # without Serper, Google comes from SerpApi
    assert [e.name for e in W.engines({"serpapi": "k"}, "")] == ["google"]


async def test_every_engine_is_asked_and_the_results_merged(keys):
    keys(web_search_api_key="brave-key-123", serper_api_key="serper-key-123", serpapi_api_key="serpapi-key-123",
         serpapi_engines="google, bing")  # fmt: skip
    assert available("web_search")
    http = Engines({r"brave": BRAVE, r"serper": SERPER, r"serpapi.*bing": BING})
    answer = await lookup(http, "web_search", "web", {"q": '"Jane Example"'})
    results = answer["web"]["results"]
    urls = [r["url"] for r in results]
    # interleaved by rank: each engine's first result, then each one's second
    assert urls == ["https://www.linkedin.com/in/jane-example-123", "https://bing-only.example/p/jane-example",
                    "https://brave-only.example/jane-example", "https://google-only.example/jane-example"]  # fmt: skip
    linkedin = results[0]
    assert linkedin["engines"] == ["brave", "google"]  # the same page from two engines, once
    assert "West Herts College" in linkedin["description"]  # the fuller summary is kept
    assert answer["engines"] == {"brave": 2, "google": 2, "bing": 1}
    # Google via Serper (key in a header, the search as JSON); not paid for twice through SerpApi
    serper = next(c for c in http.calls if "serper" in c[1])
    assert serper[0] == "POST" and serper[2]["headers"]["X-API-KEY"] == "serper-key-123"
    assert serper[2]["json"] == {"q": '"Jane Example"', "num": 10}
    engines_asked = [c[2].get("params", {}).get("engine") for c in http.calls if "serpapi" in c[1]]
    assert engines_asked == ["bing"]
    brave = next(c for c in http.calls if "brave" in c[1])
    assert brave[2]["headers"]["X-Subscription-Token"] == "brave-key-123"


async def test_one_engine_failing_does_not_lose_the_others(keys):
    keys(web_search_api_key="brave-key-123", serper_api_key="serper-key-123")
    http = Engines({r"brave": FakeResponse(402, ""), r"serper": SERPER})
    answer = await lookup(http, "web_search", "web", {"q": "x"})
    assert len(answer["web"]["results"]) == 2 and "no credits" in answer["errors"]["brave"]
    # all failing: the most telling reason is raised (no credits, so the caller stops searching)
    http = Engines({r"brave": FakeResponse(500, ""), r"serper": FakeResponse(402, "")})
    with pytest.raises(ConnectError) as err:
        await lookup(http, "web_search", "web", {"q": "x"})
    assert err.value.status == 402


async def test_serpapi_quirks(keys):
    keys(serpapi_api_key="serpapi-key-123", serpapi_engines="yandex")
    http = Engines({r"serpapi": {"error": "Yandex hasn't returned any results for this query."}})
    assert (await lookup(http, "web_search", "web", {"q": "jane"}))["web"]["results"] == []
    _method, url, kwargs = http.calls[0]
    assert url == "https://serpapi.com/search.json" and kwargs["params"]["text"] == "jane"
    assert kwargs["params"]["api_key"] == "serpapi-key-123"  # SerpApi takes its key only this way
    with pytest.raises(ConnectError) as err:  # out of searches for the month: stop, don't retry
        await lookup(Engines({r"serpapi": FakeResponse(429, "")}), "web_search", "web", {"q": "jane"})
    assert err.value.status == 402
    with pytest.raises(ConnectError):
        await lookup(Engines({r"serpapi": {"error": "Invalid API key."}}), "web_search", "web", {"q": "jane"})


async def test_dorks_rank_pages_more_engines_found(keys):
    keys(web_search_api_key="brave-key-123", serper_api_key="serper-key-123")
    http = Engines({r"brave": BRAVE, r"serper": SERPER})
    person = Entity.create(EntityType.PERSON, "Jane Example")
    cfg = ScanConfig(target=person.value, target_type=person.type, hints={})
    found = [x async for x in PersonDorksModule().run(person, http, cfg) if isinstance(x, Entity)]
    assert found[0].value == "https://www.linkedin.com/in/jane-example-123"
    assert found[0].metadata["engines"] == ["brave", "google"]
    assert person.metadata["dorks"]["searches"][0]["engines"] == {"brave": 2, "google": 2}


def test_the_owner_console_has_the_engines():
    from argus.core.runtime_config import FIELDS

    names = {f.name: f for f in FIELDS}
    assert names["serper_api_key"].kind == "secret" and names["serpapi_api_key"].kind == "secret"
    pattern = names["serpapi_engines"].pattern
    assert re.match(pattern, "google, bing,duckduckgo") and not re.match(pattern, "google, https://evil")
