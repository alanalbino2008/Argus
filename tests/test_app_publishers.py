"""1.189.0: apps a person publishes under their own name (App Store, Google Play)."""

from __future__ import annotations

from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import subjects as S
from argus.modules.identity.app_publishers import (
    AppPublishersModule,
    apple_developers,
    as_record,
    bundle_domain,
    play_app_ids,
    play_contact,
)
from tests.test_modules_offline import FakeResponse, FakeSession

APPLE = [
    {"artistName": "Jane Doe", "artistId": 11, "trackName": "Trail Log", "bundleId": "com.janedoeapps.trail",
     "releaseDate": "2019-04-01T07:00:00Z", "currentVersionReleaseDate": "2024-02-02T07:00:00Z",
     "artistViewUrl": "https://apps.apple.com/us/developer/jane-doe/id11?uo=4"},
    {"artistName": "Jane Doe", "artistId": 11, "trackName": "Tide Clock", "bundleId": "com.github.janedoe.tide",
     "releaseDate": "2021-01-01T07:00:00Z"},
    {"artistName": "Jane Doer Studios", "artistId": 12, "trackName": "Other", "bundleId": "com.doer.other"},
]  # fmt: skip
PLAY_DEV = '<a href="/store/apps/details?id=com.janedoeapps.trail">x</a><a href="/store/apps/details?id=com.janedoeapps.trail">'
PLAY_APP = """<a href="https://janedoeapps.example/" target="_blank" aria-label="Website https://janedoeapps.example/ will
open"></a><div class="Bne0R ">About the developer</div><div class="HhKIQc"><div> Jane Doe </div><div> jane@janedoeapps.example
</div><div class="mHsyY"> 12 Harbor St
Portland, OR 97201
United States </div><div> +1 503-555-0100 </div></div></div></section>"""
COMPANY_APP = PLAY_APP.replace(" Jane Doe ", " Acme Mobile Ltd ")


def test_bundle_domains_and_apple_grouping():
    assert bundle_domain("com.janedoeapps.trail") == "janedoeapps.com"
    assert bundle_domain("com.github.janedoe.tide") == "" and bundle_domain("trail") == ""
    devs = apple_developers("Jane Doe", APPLE)
    assert len(devs) == 1  # "Jane Doer Studios" is someone else
    d = devs[0]
    assert d["apps"] == ["Trail Log", "Tide Clock"] and d["domains"] == ["janedoeapps.com"]
    assert (d["first"], d["last"]) == ("2019-04-01", "2024-02-02") and d["url"].endswith("/id11")
    rec = as_record(d)
    assert rec["span"] == "2019-2024" and "janedoeapps.com" in rec["about"] and rec["about"].startswith("2 apps")


def test_play_contact_section():
    assert play_app_ids(PLAY_DEV) == ["com.janedoeapps.trail"]
    c = play_contact(PLAY_APP)
    assert c["name"] == "Jane Doe" and c["email"] == "jane@janedoeapps.example" and c["phone"] == "+1 503-555-0100"
    assert c["address"] == "12 Harbor St, Portland, OR 97201, United States"
    assert (c["town"], c["state"], c["website"]) == ("Portland", "OR", "https://janedoeapps.example/")
    assert play_contact("<div>no section</div>") == {}


async def test_module_records_and_company_contacts_not_taken():
    routes = {r"itunes\.apple\.com": FakeResponse(200, {"results": APPLE}),
              r"apps/developer\?id=Jane%20Doe": FakeResponse(200, PLAY_DEV),
              r"apps/details\?id=com\.janedoeapps\.trail": FakeResponse(200, PLAY_APP)}  # fmt: skip
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    cfg = ScanConfig(target=person.value, target_type=person.type, hints={"city": "Portland"})
    assert [x async for x in AppPublishersModule().run(person, FakeSession(routes), cfg)] == []
    apps = person.metadata["apps"]
    assert [a["register"] for a in apps] == ["Google Play developer", "App Store developer"]  # known town first
    play = apps[0]
    assert (
        play["email"] == "jane@janedoeapps.example" and play["town"] == "Portland" and "contact jane@" in play["about"]
    )

    routes[r"apps/details\?id=com\.janedoeapps\.trail"] = FakeResponse(200, COMPANY_APP)
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0)
    [x async for x in AppPublishersModule().run(person, FakeSession(routes), cfg)]
    play = next(a for a in person.metadata["apps"] if a["register"] == "Google Play developer")
    assert "email" not in play and "address" not in play  # the listing names a company, not her

    recs = S._record_candidates(person, {"kind": "name", "value": "Jane Doe"}, "inv1")
    assert any(r["label"].startswith("App Store developer: 2 apps") for r in recs)
    assert "app_publishers" in S.SEARCHES["name"]["modules"]
