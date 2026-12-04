"""Search dorks for a person (1.149.0): targeted searches from everything known, and searches spaced out so a
search plan's rate limit never loses them."""

from __future__ import annotations

import time

import pytest

from argus.accounts import connectors
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import subjects as S
from argus.modules.identity.person_dorks import (
    MAX_SEARCHES,
    PersonDorksModule,
    any_site,
    context_of,
    handle_plan,
    name_plan,
)
from argus.modules.identity.web_mentions import MAX_QUERY
from tests.test_modules_offline import FakeResponse
from tests.test_phone import SearchSession

HINTS = {"city": "Hemel Hempstead", "employer": "Royal Mail", "past_employers": ["McDonald's", "Royal Mail"],
         "schools": ["West Herts College", "Laureate Academy"]}  # fmt: skip
RESULTS = {"web": {"results": [
    {"url": "https://www.hertsnews.example/awards-2024", "title": "College awards night",
     "description": "Jane Example, a student at West Herts College, won the engineering prize. Hemel Hempstead."},
    {"url": "https://www.linkedin.com/in/jane-example-123", "title": "Jane Example - Postal Worker - Royal Mail | LinkedIn",
     "description": "Experience: Royal Mail · Education: West Herts College · Location: Hemel Hempstead"},
    {"url": "https://linktr.ee/jane.example", "title": "Jane Example | Linktree", "description": "Instagram, TikTok"},
    {"url": "https://www.example.org/janet-examples", "title": "Janet Examples", "description": "Someone else"},
]}}  # fmt: skip


@pytest.fixture
def search_key(monkeypatch):
    monkeypatch.setenv("ARGUS_WEB_SEARCH_API_KEY", "own-search-key")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_the_name_is_searched_with_each_known_detail_on_its_own():
    plan = {q: why for why, q in name_plan("Jane Example", HINTS)}
    for detail in ("Hemel Hempstead", "Royal Mail", "McDonald's", "West Herts College", "Laureate Academy"):
        assert f'"Jane Example" "{detail}"' in plan, detail
    assert sum('"Royal Mail"' in q for q in plan) == 1  # a past employer that is also the current one: once
    assert 'intitle:"Jane Example"' in plan and '"Jane Example" site:linkedin.com/in' in plan
    assert any("site:linktr.ee" in q for q in plan) and any("site:rocketreach.co" in q for q in plan)
    assert any("site:ac.uk" in q for q in plan)  # a school is known: school and university sites
    assert not any("site:ac.uk" in q for _, q in name_plan("Jane Example", {}))
    assert all(len(q) <= MAX_QUERY for q in plan) and len(plan) <= MAX_SEARCHES
    assert context_of({"city": 'Leeds" OR "x', "employer": "ab"}) == ["Leeds OR x"]  # quotes can't break out


def test_a_username_is_looked_for_where_handles_are_reused():
    plan = [q for _, q in handle_plan("_jane.example_")]
    assert "site:tiktok.com" in plan[0] and "site:soundcloud.com" in plan[0] and "site:linktr.ee" in plan[1]
    assert plan[2] == 'intitle:"_jane.example_"'
    assert len(any_site('"x"', ("a.com",))) <= MAX_QUERY and any_site('"x"', ("a.com",)) == '"x" site:a.com'


async def test_results_are_checked_and_ranked_by_what_they_share(search_key):
    session = SearchSession(FakeResponse(200, RESULTS))
    person = Entity.create(EntityType.PERSON, "Jane Example")
    module = PersonDorksModule()
    assert PersonDorksModule.is_configured() and module.can_handle(person)
    cfg = ScanConfig(target=person.value, target_type=person.type, hints=HINTS)
    found = [x async for x in module.run(person, session, cfg) if isinstance(x, Entity)]
    assert len(session.params) == len(name_plan("Jane Example", HINTS))
    values = [e.value for e in found]
    assert "https://www.example.org/janet-examples" not in values  # the name isn't on it: a near miss
    # first what names the most known details: the LinkedIn result (employer, college, town), then the news page
    assert values[:2] == ["https://www.linkedin.com/in/jane-example-123", "https://www.hertsnews.example/awards-2024"]
    news = found[1]
    assert news.metadata["category"] == "mention" and set(news.metadata["matched"]) == {
        "hemel hempstead",
        "west herts college",
    }
    linkedin = found[0]
    assert linkedin.type == EntityType.SOCIAL_PROFILE
    assert linkedin.metadata["profile"]["company"] == "Royal Mail"
    assert person.metadata["dorks"]["kept"] == 3 and person.metadata["dorks"]["searches"][0]["looked_for"].startswith(
        "with "
    )
    assert not module.can_handle(
        Entity.create(EntityType.PERSON, "Jane Example", depth=1)
    )  # what is found: not searched


def test_page_candidates_score_on_the_known_details_they_name():
    known = S.clean_known({"names": ["Jane Example"], "city": "Hemel Hempstead", "schools": ["West Herts College"]})
    page = {"kind": "page", "value": "https://www.hertsnews.example/awards-2024", "grade": "possible",
            "facts": {"bio": RESULTS["web"]["results"][0]["description"]}}  # fmt: skip
    result = S.score(page, known)
    assert any("known town" in a for a in result["agree"]) and any("known school" in a for a in result["agree"])
    assert "person_dorks" in S.SEARCHES["name"]["modules"] and "person_dorks" in S.SEARCHES["username"]["modules"]
    assert S.hints(known)["schools"] == ["West Herts College"]


async def test_searches_are_spaced_to_the_plans_rate(search_key, monkeypatch):
    monkeypatch.setenv("ARGUS_WEB_SEARCH_PER_SECOND", "5")
    get_settings.cache_clear()
    session = SearchSession(FakeResponse(200, {"web": {"results": []}}))
    started = time.monotonic()
    for _ in range(4):
        await connectors.call_source(session, "web_search", "web", {"q": "x"}, "key-123456")
    assert time.monotonic() - started >= 3 * 1.05 / 5 - 0.01


class _Flaky:
    """Too many requests once, then an answer."""

    def __init__(self):
        self.calls = 0

    def get(self, url, **kwargs):
        self.calls += 1
        return _Ctx(
            FakeResponse(429, "", {"Retry-After": "0.01"}) if self.calls == 1 else FakeResponse(200, {"web": {}})
        )


class _Ctx:
    def __init__(self, resp):
        self.resp = resp

    async def __aenter__(self):
        return self.resp

    async def __aexit__(self, *exc):
        return False


async def test_a_rate_limited_search_is_waited_out_and_tried_again(search_key):
    http = _Flaky()
    assert await connectors.call_source(http, "web_search", "web", {"q": "x"}, "key-123456") == {"web": {}}
    assert http.calls == 2


def test_the_rate_is_set_in_the_owner_console():
    from argus.core.runtime_config import FIELDS

    field = next(f for f in FIELDS if f.name == "web_search_per_second")
    assert field.section == "sources" and field.kind == "int"


def test_a_detail_is_searched_again_when_its_sources_or_details_change():
    known = S.clean_known({"names": ["Jane Example"], "usernames": ["jane_ex"], "city": "Leeds"})
    sources = {"web_mentions", "username_hunter"}
    first = S.searches(known, set(), sources)
    done = {s["done"] for s in first}
    assert S.searches(known, done, sources) == []  # nothing new: nothing to search
    assert {s["kind"] for s in S.searches(known, done, sources | {"person_dorks"})} == {
        "name",
        "username",
    }  # a new technique
    with_school = {**known, "schools": ["Leeds College"]}
    assert [s["kind"] for s in S.searches(with_school, done, sources)] == [
        "name",
        "username",
    ]  # searched with the school
    assert S.searches(known, done | {"name:jane example"}, sources) == []
    # records from before this (plain keys) don't count as searched: those details are searched once more
    assert (
        len(S.searches(known, S.searched_keys({"searched": ["name:jane example", "username:jane_ex"]}), sources)) == 2
    )


def test_more_techniques_from_what_is_known():
    plan = [
        q for _, q in name_plan("Alan Albino Pathippillil", {**HINTS, "usernames": ["_alan.albino_", "alanalbino"]})
    ]
    assert '"Alan Albino Pathippillil" "_alan.albino_"' in plan  # the name with a known handle
    assert '"Alan Pathippillil" "Royal Mail"' in plan and '"Alan Pathippillil" site:linkedin.com/in' in plan
    assert len(plan) <= MAX_SEARCHES
    module = PersonDorksModule()
    _, pattern = module.plan(Entity.create(EntityType.PERSON, "Alan Albino Pathippillil"), {})
    assert pattern.search("Alan Pathippillil - Royal Mail") and pattern.search("Alan Albino Pathippillil")
    email_plan, handle = module.plan(Entity.create(EntityType.EMAIL, "jane.example84@gmail.com"), {})
    assert "site:tiktok.com" in email_plan[0][1] and '"jane.example84"' in email_plan[0][1]
    assert handle.search("tiktok.com/@jane.example84") and not handle.search("jane.example845")
    assert module.plan(Entity.create(EntityType.EMAIL, "info@acme.example"), {}) == ([], None)
    known = S.clean_known({"usernames": ["jane_ex"], "profiles": ["https://www.instagram.com/_jane.ex_/"]})
    assert S.hints(known)["usernames"] == ["jane_ex", "_jane.ex_"]
