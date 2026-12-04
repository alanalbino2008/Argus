"""Walled profiles without a SocialFetch key (1.146.0): what the search engine shows of a LinkedIn, X or Facebook
profile, and learning from the person's own known accounts."""

from __future__ import annotations

import pytest

from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import subjects as S
from argus.modules.identity.profile_snippets import ProfileSnippetsModule, linkedin_summary, summary
from tests.test_modules_offline import FakeResponse
from tests.test_phone import SearchSession

PROFILE = "https://www.linkedin.com/in/jane-doe-4a5b6c"
RESULTS = {"web": {"results": [
    {"url": "https://uk.linkedin.com/in/jane-doe-77", "title": "Jane Doe - Nurse - NHS | LinkedIn",
     "description": "Experience: NHS · Location: Bristol"},  # a namesake: never used
    {"url": "https://uk.linkedin.com/in/jane-doe-4a5b6c", "title": "Jane Doe - Senior Data Engineer - Acme Logistics | LinkedIn",
     "description": "Building data pipelines. Experience: Acme Logistics · Education: University of Leeds · "
                    "Location: Leeds, England, United Kingdom · 500+ connections on LinkedIn. View Jane Doe&#39;s "
                    "profile on LinkedIn, a professional community of 1 billion members."},
]}}  # fmt: skip


@pytest.fixture
def search_key(monkeypatch):
    monkeypatch.setenv("ARGUS_WEB_SEARCH_API_KEY", "own-search-key")
    monkeypatch.delenv("ARGUS_SOCIALFETCH_API_KEY", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_a_linkedin_result_gives_name_headline_employer_school_and_town():
    facts = linkedin_summary(RESULTS["web"]["results"][1]["title"], RESULTS["web"]["results"][1]["description"])
    assert facts["display_name"] == "Jane Doe"
    assert facts["company"] == "Acme Logistics" and facts["education"] == ["University of Leeds"]
    assert facts["location"] == "Leeds, England, United Kingdom"
    assert (
        facts["bio"].startswith("Senior Data Engineer - Acme Logistics") and "Building data pipelines" in facts["bio"]
    )
    assert "connections" not in facts["bio"] and "professional community" not in facts["bio"]
    # the other ways LinkedIn titles its results
    other = linkedin_summary(
        "Jane Doe \u2013 Product Manager at Globex | LinkedIn", "Location: London · 312 connections"
    )
    assert other["company"] == "Globex" and other["location"] == "London" and other["display_name"] == "Jane Doe"
    assert "company" not in linkedin_summary("Jane Doe | LinkedIn", "")
    assert summary("X", "Jane Doe (@janedoe84) / X", "Nurse in Leeds")["bio"] == "Nurse in Leeds"


async def test_the_search_engine_summary_fills_a_walled_profile(search_key):
    session = SearchSession(FakeResponse(200, RESULTS))
    entity = Entity.create(EntityType.SOCIAL_PROFILE, PROFILE, metadata={"platform": "LinkedIn"})
    module = ProfileSnippetsModule()
    assert ProfileSnippetsModule.is_configured() and module.can_handle(entity)
    cfg = ScanConfig(target=entity.value, target_type=entity.type)
    assert [x async for x in module.run(entity, session, cfg)] == []
    assert session.params[0]["q"] == '"jane-doe-4a5b6c" site:linkedin.com'
    profile = entity.metadata["profile"]
    assert profile["company"] == "Acme Logistics" and profile["location"].startswith("Leeds")  # not the namesake's
    assert entity.metadata["search_summary"]["found"] is True
    assert not module.can_handle(entity)  # it has its details now: never searched twice


async def test_only_that_profile_counts(search_key):
    session = SearchSession(FakeResponse(200, {"web": {"results": RESULTS["web"]["results"][:1]}}))
    entity = Entity.create(EntityType.SOCIAL_PROFILE, PROFILE, metadata={"platform": "LinkedIn"})
    cfg = ScanConfig(target=entity.value, target_type=entity.type)
    assert [x async for x in ProfileSnippetsModule().run(entity, session, cfg)] == []
    assert "profile" not in entity.metadata and entity.metadata["search_summary"]["found"] is False


def test_when_it_runs(search_key, monkeypatch):
    module = ProfileSnippetsModule()
    linkedin = Entity.create(EntityType.SOCIAL_PROFILE, PROFILE)
    assert module.can_handle(linkedin)
    assert not module.can_handle(Entity.create(EntityType.SOCIAL_PROFILE, "https://www.instagram.com/janedoe84"))
    assert not module.can_handle(Entity.create(EntityType.SOCIAL_PROFILE, PROFILE, depth=2))
    found = Entity.create(EntityType.SOCIAL_PROFILE, PROFILE, metadata={"profile": {"display_name": "Jane Doe"}})
    assert not module.can_handle(found)  # web search already gave its summary
    module.spent = 5
    assert not module.can_handle(linkedin)  # at most five searches a scan
    monkeypatch.setenv("ARGUS_SOCIALFETCH_API_KEY", "sf-key-123456")
    get_settings.cache_clear()
    assert not ProfileSnippetsModule().can_handle(linkedin)  # the viewing service reads the whole profile


def test_profile_searches_use_it():
    assert "profile_snippets" in S.SEARCHES["profile"]["modules"]
    assert "profile_snippets" in S.SEARCHES["name"]["modules"]


def _own(url, facts):
    key = S.key_of("profile", url)
    return {"id": S.candidate_id(key), "key": key, "kind": "profile", "value": url, "label": f"LinkedIn: {url}",
            "facts": facts}  # fmt: skip


def test_the_persons_own_accounts_are_learned_from():
    known = S.clean_known({"names": ["Jane Doe"], "profiles": [PROFILE, "https://www.instagram.com/janedoe84"]})
    data = {"known": known, "suggestions": [], "dismissed_suggestions": []}
    facts = linkedin_summary(RESULTS["web"]["results"][1]["title"], RESULTS["web"]["results"][1]["description"])
    stranger = {**_own("https://www.linkedin.com/in/someone-else", {"company": "Globex"}), "key": "profile:other"}
    added = S.from_known_accounts(data, [_own(PROFILE, facts), stranger])
    got = {s["field"]: s for s in data["suggestions"]}
    assert added == len(data["suggestions"]) >= 3
    assert got["employer"]["value"] == "Acme Logistics" and got["city"]["value"] == "Leeds"
    assert got["schools"]["value"] == "University of Leeds"
    assert "your known account" in got["employer"]["why"]
    assert all(s["value"] != "Globex" for s in data["suggestions"])  # only the person's own accounts
    assert S.from_known_accounts(data, [_own(PROFILE, facts)]) == 0  # offered once
    data["suggestions"], data["dismissed_suggestions"] = [], [got["employer"]["id"]]
    S.from_known_accounts(data, [_own(PROFILE, facts)])
    assert "employer" not in {s["field"] for s in data["suggestions"]}  # a dismissed one stays dismissed
