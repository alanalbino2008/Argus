"""More ways to find a person (1.152.0): Google Lens and Yandex on a known picture, posts and news, archived
copies of the pages found, and breaches and pastes in the person search."""

from __future__ import annotations

import pytest

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import subjects as S
from argus.modules.identity.deep_person import ReverseImageModule
from argus.modules.identity.news_mentions import NewsMentionsModule, news_plan
from argus.modules.identity.page_archive import PageArchiveModule, personal_emails
from argus.modules.identity.person_dorks import SOCIAL_POSTS, handle_plan, name_plan
from argus.modules.threat_intel.hibp import HibpModule, paste_url
from tests.test_modules_offline import FakeResponse, FakeSession
from tests.test_web_search_engines import Engines

E = EntityType
KNOWN = S.clean_known({"names": ["Jane Example"], "emails": ["jane.example84@gmail.com"], "city": "Leeds"})
PICTURE = "https://cdn.example.org/avatars/jane.jpg"


@pytest.fixture
def keys(monkeypatch):
    def use(**values):
        for name, value in values.items():
            monkeypatch.setenv(f"ARGUS_{name.upper()}", value)
        get_settings.cache_clear()

    for name in ("WEB_SEARCH_API_KEY", "SERPER_API_KEY", "SERPAPI_API_KEY", "TINEYE_API_KEY", "HIBP_API_KEY"):
        monkeypatch.delenv(f"ARGUS_{name}", raising=False)
    get_settings.cache_clear()
    yield use
    get_settings.cache_clear()


async def run(module, entity, session, **config):
    cfg = ScanConfig(target=entity.value, target_type=entity.type, **config)
    items = [x async for x in module.run(entity, session, cfg)]
    return [x for x in items if isinstance(x, Entity)], [x for x in items if not isinstance(x, Entity)]


def candidates(entities, relations=(), search=None):
    g = IntelligenceGraph("t")
    for e in entities:
        g.add_entity(e)
    for r in relations:
        g.add_relation(r)
    found = S.from_graph(g, search or {"kind": "name", "value": "Jane Example"}, "inv")
    for c in found:
        c.update(S.score(c, KNOWN))
    return {c["value"]: c for c in found}


# ---------------------------------------------------------------------------- 1. Google Lens and Yandex
LENS = {"exact_matches": [{"link": "https://www.instagram.com/jane.example/", "title": "Jane (@jane.example)"},
                          {"link": "https://leedsrunners.example/members/jane", "title": "Members"}]}  # fmt: skip
YANDEX = {"image_results": [{"link": "https://vk.com/someone.else", "title": "Someone"},
                            {"link": "https://leedsrunners.example/members/jane/", "title": "Members"}]}  # fmt: skip


async def test_a_known_picture_is_looked_for_with_google_lens_and_yandex(keys):
    keys(serpapi_api_key="serpapi-key-123")
    http = Engines({r"serpapi.*google_lens": LENS, r"serpapi.*yandex_images": YANDEX})
    picture = Entity.create(E.URL, PICTURE)
    module = ReverseImageModule()
    assert ReverseImageModule.is_configured() and module.can_handle(picture)
    found, _ = await run(module, picture, http, hints={"image_search": True})
    asked = {c[2]["params"]["engine"]: c[2]["params"] for c in http.calls}
    assert asked["google_lens"]["type"] == "exact_matches" and asked["google_lens"]["url"] == PICTURE
    assert asked["yandex_images"]["url"] == PICTURE
    by_value = {e.value: e for e in found}
    insta = by_value["https://www.instagram.com/jane.example"]
    assert insta.type == E.SOCIAL_PROFILE and insta.metadata["same_picture"] and insta.confidence == 0.8
    club = by_value["https://leedsrunners.example/members/jane"]
    assert club.metadata["same_picture"] and club.metadata["engines"] == ["google lens", "yandex images"]
    other = by_value["https://vk.com/someone.else"]
    assert not other.metadata["same_picture"] and other.metadata["similar_picture"] and other.confidence == 0.4
    assert picture.metadata["same_picture_matches"] == 2
    # the very same picture first
    assert [e.value for e in found][-1] == "https://vk.com/someone.else"
    cands = candidates(found)
    assert cands["https://vk.com/someone.else"]["grade"] == "possible"
    assert cands["https://vk.com/someone.else"]["facts"]["similar_picture"]
    assert cands["https://www.instagram.com/jane.example"]["grade"] == "strong"
    assert not module.can_handle(Entity.create(E.URL, PICTURE, depth=1))


async def test_only_a_search_engine_key_is_needed(keys):
    keys(serper_api_key="serper-key-123")
    http = Engines({r"serper.*lens": {"organic": [{"link": "https://example.net/p/1", "title": "x"}]}})
    found, _ = await run(ReverseImageModule(), Entity.create(E.URL, PICTURE), http, hints={"image_search": True})
    assert found[0].metadata["similar_picture"]  # Serper's Lens lists similar pictures too: not counted as same
    assert http.calls[0][0] == "POST" and http.calls[0][2]["json"] == {"url": PICTURE}
    # never for an address scanned on its own
    assert (await run(ReverseImageModule(), Entity.create(E.URL, PICTURE), http))[0] == []


# ---------------------------------------------------------------------------- 2. posts and news
def test_posts_on_the_social_networks_are_searched():
    plan = [q for _, q in name_plan("Jane Example", {})]
    assert any(all(f"site:{s}" in q for s in SOCIAL_POSTS[:4]) for q in plan)
    assert '"Jane Example" (site:linkedin.com/posts OR site:linkedin.com/pulse)' in plan
    assert any('"@jane_ex"' in q and "site:tiktok.com" in q for _, q in handle_plan("jane_ex"))


BRAVE_NEWS = {"results": [
    {"url": "https://www.yorkshirepost.example/news/leeds-runner", "title": "Leeds runner Jane Example raises £2,000",
     "description": "Jane Example of Leeds ran the half marathon", "age": "2 years ago"},
    {"url": "https://www.example-news.example/other", "title": "Janet Examples wins", "description": "nothing"},
]}  # fmt: skip
SERPAPI_NEWS = {"news_results": [{"title": "Charity roundup", "link": "https://local.example/roundup",
                                  "stories": [{"title": "Jane Example's bake sale", "link": "https://local.example/bake",
                                               "source": {"name": "Local News"}, "date": "03/02/2024"}]}]}  # fmt: skip


async def test_news_articles_that_name_the_person(keys):
    keys(web_search_api_key="brave-key-123", serpapi_api_key="serpapi-key-123")
    http = Engines({r"brave.*news": BRAVE_NEWS, r"serpapi.*google_news": SERPAPI_NEWS})
    person = Entity.create(E.PERSON, "Jane Example")
    module = NewsMentionsModule()
    assert NewsMentionsModule.is_configured() and module.can_handle(person)
    found, _ = await run(module, person, http, hints={"city": "Leeds", "employer": "Royal Mail"})
    assert news_plan("Jane Example", {"city": "Leeds", "employer": "Royal Mail"}) == [
        '"Jane Example"', '"Jane Example" "Leeds"', '"Jane Example" "Royal Mail"']  # fmt: skip
    assert len(http.calls) == 6  # three searches, each on Brave News and Google News
    values = [e.value for e in found]
    assert values[0] == "https://www.yorkshirepost.example/news/leeds-runner"  # names the known town: first
    assert "https://local.example/bake" in values  # a story grouped under another item
    assert "https://www.example-news.example/other" not in values and "https://local.example/roundup" not in values
    bake = next(e for e in found if e.value == "https://local.example/bake")
    assert bake.metadata["mention_kind"] == "news" and bake.metadata["snippet"].startswith("Local News")
    cand = candidates(found)["https://www.yorkshirepost.example/news/leeds-runner"]
    assert cand["facts"]["mention_kind"] == "news" and any("known town" in a for a in cand["agree"])
    assert "news_mentions" in S.SEARCHES["name"]["modules"]


# ---------------------------------------------------------------------------- 3. archived copies of pages
CDX = [["timestamp", "statuscode", "digest"], ["20190304000000", "200", "a"], ["20230105000000", "200", "b"]]
SNAPSHOT = """<html><head><title>Leeds Runners: members</title>
<meta property="og:description" content="Our members"></head><body>
Jane Example (jane.example84@gmail.com, instagram <a href="https://www.instagram.com/jane.example/">@jane.example</a>)
Contact news@leedsrunners.example or <a href="https://leedsrunners.example/join">join</a>
</body></html>"""


async def test_found_pages_are_read_from_the_archive():
    session = FakeSession({r"cdx/search": FakeResponse(200, CDX),
                           r"web/20230105000000id_/": FakeResponse(200, SNAPSHOT)})  # fmt: skip
    page = Entity.create(E.URL, "https://leedsrunners.example/members", depth=1,
                         metadata={"category": "mention", "mention_kind": "web page", "snippet": "Members"})  # fmt: skip
    module = PageArchiveModule()
    assert module.can_handle(page)
    found, relations = await run(module, page, session)
    archive = page.metadata["archive"]
    assert archive["first_archived"] == "2019-03-04" and archive["last_archived"] == "2023-01-05"
    assert archive["versions"] == 2 and archive["emails"] == ["jane.example84@gmail.com"]  # not news@ the site
    assert archive["links"] == ["https://www.instagram.com/jane.example"]  # not the site's own pages
    assert {e.type for e in found} == {E.EMAIL, E.SOCIAL_PROFILE} and len(relations) == 2
    assert all(e.depth == 2 and "archived copy" in e.metadata["origin"] for e in found)
    cand = candidates([page])["https://leedsrunners.example/members"]
    assert any("known email" in a for a in cand["agree"])  # the archived copy names a known address
    assert cand["facts"]["archive"]["versions"] == 2
    assert not module.can_handle(Entity.create(E.URL, "https://x.example", depth=1))  # not a page about them
    assert "page_archive" in S.SEARCHES["name"]["modules"] and "page_archive" in S.SEARCHES["email"]["modules"]


async def test_the_archive_is_read_for_a_limited_number_of_pages():
    session = FakeSession({r"cdx/search": FakeResponse(200, [["timestamp"]])})
    module = PageArchiveModule()
    for i in range(13):
        page = Entity.create(E.URL, f"https://p{i}.example/x", depth=1, metadata={"category": "mention"})
        if module.can_handle(page):
            await run(module, page, session)
    assert module.read == 12
    assert personal_emails(b"jane.doe@site.example info@site.example x@site.example", "site.example") == [
        "jane.doe@site.example"]  # fmt: skip


# ---------------------------------------------------------------------------- 4. breaches and pastes
PASTES = [{"Source": "Pastebin", "Id": "8Q0BvKD8", "Title": "dump", "Date": "2014-03-04T19:14:54Z", "EmailCount": 139},
          {"Source": "AdHocUrl", "Id": "http://siph0n.example/leaks.php?id=1", "Date": None, "EmailCount": 30},
          {"Source": "OptOut", "Id": "x"}]  # fmt: skip
BREACHES = [{"Name": "Canva", "Title": "Canva", "Domain": "canva.com", "BreachDate": "2019-05-24",
             "DataClasses": ["Email addresses", "Names", "Usernames"], "IsVerified": True}]  # fmt: skip


async def test_breaches_and_pastes_reach_the_person_search(monkeypatch):
    monkeypatch.setenv("ARGUS_HIBP_API_KEY", "hibp-key-1234567")
    get_settings.cache_clear()
    try:
        session = FakeSession({r"breachedaccount/": FakeResponse(200, BREACHES),
                               r"pasteaccount/": FakeResponse(200, PASTES)})  # fmt: skip
        email = Entity.create(E.EMAIL, "jane.example84@gmail.com")
        found, relations = await run(HibpModule(), email, session)
    finally:
        get_settings.cache_clear()
    assert email.metadata["breached_services"] == ["canva.com"] and email.metadata["paste_count"] == 3
    pastes = [e for e in found if e.type == E.URL]
    assert [p.value for p in pastes] == ["https://pastebin.com/8Q0BvKD8", "http://siph0n.example/leaks.php?id=1"]
    assert pastes[0].metadata["mention_kind"] == "paste site" and pastes[0].metadata["category"] == "mention"
    assert PageArchiveModule().can_handle(pastes[0])  # pastes are often deleted: their archived copy is read
    breach = next(e for e in found if e.type == E.BREACH)
    rels = [r for r in relations if r.target_id == breach.id]
    cands = candidates([*found, email], rels, {"kind": "email", "value": email.value})
    record = cands["Data breach: Canva (jane.example84@gmail.com)"]
    assert record["kind"] == "record" and record["facts"]["record"] == "Data breach"
    assert record["facts"]["exposed"] == ["Email addresses", "Names", "Usernames"]
    assert any("known email" in a for a in record["agree"])
    assert cands["https://pastebin.com/8Q0BvKD8"]["facts"]["mention_kind"] == "paste site"
    assert paste_url({"Source": "Pastebin", "Id": "../etc"}) is None
    assert paste_url({"Source": "AdHocUrl", "Id": "javascript:alert(1)"}) is None


async def test_no_breaches_still_looks_for_pastes(monkeypatch):
    monkeypatch.setenv("ARGUS_HIBP_API_KEY", "hibp-key-1234567")
    get_settings.cache_clear()
    try:
        session = FakeSession({r"breachedaccount/": FakeResponse(404, ""),
                               r"pasteaccount/": FakeResponse(200, PASTES[:1])})  # fmt: skip
        email = Entity.create(E.EMAIL, "jane.example84@gmail.com")
        found, _ = await run(HibpModule(), email, session)
    finally:
        get_settings.cache_clear()
    assert email.metadata["breach_count"] == 0 and [e.value for e in found] == ["https://pastebin.com/8Q0BvKD8"]
