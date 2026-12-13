"""1.186.0: official accounts listed on Wikidata, found from a known account, a username or a name."""

from __future__ import annotations

from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import subjects as S
from argus.intel.identity import _link_grade
from argus.modules.identity.public_records import wikidata_people
from argus.modules.identity.wikidata_accounts import WikidataAccountsModule, accounts_from_claims, property_for
from tests.test_modules_offline import FakeResponse, FakeSession


def claim(value, rank="normal"):
    return {"rank": rank, "mainsnak": {"datavalue": {"value": value}}}


CLAIMS = {
    "P31": [claim({"id": "Q5"})],
    "P2002": [claim("janedoe_mp"), claim("old_handle", rank="deprecated")],
    "P2037": [claim("jdoe")],
    "P2397": [claim("UC123abcDEF")],
    "P4033": [claim("jane@mastodon.example")],
    "P856": [claim("https://janedoe.example")],
}
ITEMS = {"entities": {"Q42": {"claims": CLAIMS, "labels": {"en": {"value": "Jane Doe"}},
                              "descriptions": {"en": {"value": "British politician"}}},
                      "Q43": {"claims": {"P31": [claim({"id": "Q4167410"})]}}}}  # fmt: skip


def test_accounts_from_claims():
    accounts = {a["platform"]: a["url"] for a in accounts_from_claims(CLAIMS)}
    assert accounts == {"X": "https://x.com/janedoe_mp", "GitHub": "https://github.com/jdoe",
                        "YouTube": "https://www.youtube.com/channel/UC123abcDEF",
                        "Mastodon": "https://mastodon.example/@jane", "Website": "https://janedoe.example"}  # fmt: skip


def test_property_for_profile_links():
    assert property_for("https://twitter.com/janedoe_mp") == ("P2002", "janedoe_mp")
    assert property_for("https://www.linkedin.com/in/jane-doe-123/") == ("P6634", "jane-doe-123")
    assert property_for("https://www.youtube.com/channel/UC123abcDEF") == ("P2397", "UC123abcDEF")
    assert property_for("https://www.youtube.com/@jane") is None  # a handle, not the channel ID Wikidata keeps
    assert property_for("https://bsky.app/profile/jane.example") == ("P12361", "jane.example")
    assert property_for("https://example.com/jane") is None


class ParamSession(FakeSession):
    """Routes on the query parameters too (the module passes them separately)."""

    def get(self, url, params=None, **kw):
        return super().get(url + "?" + "&".join(f"{k}={v}" for k, v in (params or {}).items()), **kw)


async def run(entity):
    session = ParamSession({r"list=search": FakeResponse(200, {"query": {"search": [{"title": "Q42"}, {"title": "Q43"}]}}),
                            r"wbgetentities": FakeResponse(200, ITEMS)})  # fmt: skip
    cfg = ScanConfig(target=entity.value, target_type=entity.type)
    return [x async for x in WikidataAccountsModule().run(entity, session, cfg) if isinstance(x, Entity)], session


async def test_from_a_known_account_strong():
    start = Entity.create(EntityType.SOCIAL_PROFILE, "https://x.com/janedoe_mp", depth=0)
    assert WikidataAccountsModule().can_handle(start)
    found, session = await run(start)
    urls = {e.value: e for e in found}
    assert "https://www.wikidata.org/wiki/Q42" in urls and "https://www.wikidata.org/wiki/Q43" not in urls
    assert "https://x.com/janedoe_mp" not in urls  # the account it started from
    gh = urls["https://github.com/jdoe"]
    assert _link_grade(gh) == "strong" and gh.metadata["wikidata"] == "Q42"
    assert "https://janedoe.example" not in urls  # websites stay as links on the entry
    assert len(session.requested) == 2 and "haswbstatement:P2002=janedoe_mp" in session.requested[0]


async def test_from_a_username_probable():
    found, _ = await run(Entity.create(EntityType.USERNAME, "jdoe", depth=0))
    gh = next(e for e in found if e.value == "https://x.com/janedoe_mp")
    assert _link_grade(gh) == "probable"


def test_name_search_keeps_listed_accounts_as_links():
    search = {"search": [{"id": "Q42", "label": "Jane Doe", "description": "British politician"}]}
    people = wikidata_people(search, ITEMS, "Jane Doe")
    assert "https://github.com/jdoe" in people[0]["facts"]["links"]
    assert (
        "wikidata_accounts" in S.SEARCHES["username"]["modules"]
        and "wikidata_accounts" in S.SEARCHES["profile"]["modules"]
    )
