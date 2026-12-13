"""1.190.0: podcasts a person hosts, and what a Flickr profile shows."""

from __future__ import annotations

from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import subjects as S
from argus.modules.identity.podcasts import PodcastsModule, authors, feed_details, shows
from argus.modules.identity.profile_enricher import EXTRACTORS, PLATFORM_HOSTS, flickr_profile
from tests.test_modules_offline import FakeResponse, FakeSession

RESULTS = [
    {"artistName": "Jane Doe & Sam Roe", "collectionName": "Harbor Talk", "trackCount": 120, "primaryGenreName": "News",
     "releaseDate": "2026-11-01T10:00:00Z", "feedUrl": "https://feeds.example.org/harbor",
     "collectionViewUrl": "https://podcasts.apple.com/us/podcast/harbor-talk/id1?uo=4"},
    {"artistName": "Jane Dawson", "collectionName": "Not Her", "feedUrl": "https://feeds.example.org/other"},
]  # fmt: skip
FEED = (
    b"""<?xml version="1.0"?><rss xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd"><channel>
<title>Harbor Talk</title><link>https://harbortalk.example/</link><language>en-gb</language>
<itunes:owner><itunes:name>Jane Doe</itunes:name><itunes:email>jane@harbortalk.example</itunes:email></itunes:owner>
<item><title>Episode 1</title>"""
    + b"x" * 200
)
OTHER_OWNER = FEED.replace(b"<itunes:name>Jane Doe", b"<itunes:name>Big Network Ltd")


def test_authors_and_shows():
    assert authors("Jane Doe, John Roe & Ann Poe and Max Low") == ["Jane Doe", "John Roe", "Ann Poe", "Max Low"]
    found = shows("Jane Doe", RESULTS)
    assert len(found) == 1 and found[0]["co_hosts"] == ["Sam Roe"] and found[0]["date"] == "2026-11-01"
    assert found[0]["url"].endswith("/id1")


def test_feed_owner_email_only_when_owner_is_the_person():
    d = feed_details("Jane Doe", FEED)  # the feed is cut before its episodes and still parses
    assert d == {"website": "https://harbortalk.example/", "language": "en-gb", "owner": "Jane Doe",
                 "email": "jane@harbortalk.example"}  # fmt: skip
    other = feed_details("Jane Doe", OTHER_OWNER)
    assert "email" not in other and other["owner"] == "Big Network Ltd"
    assert feed_details("Jane Doe", b"not xml <<") == {}
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss><channel>&b;</channel></rss>'
    )
    assert feed_details("Jane Doe", bomb) == {}  # entity definitions are refused


async def test_module_records():
    routes = {r"itunes\.apple\.com": FakeResponse(200, {"results": RESULTS}),
              r"feeds\.example\.org/harbor": FakeResponse(200, FEED)}  # fmt: skip
    person = Entity.create(EntityType.PERSON, "Jane Doe", depth=0, source_module="podcasts")
    cfg = ScanConfig(target=person.value, target_type=person.type)
    assert [x async for x in PodcastsModule().run(person, FakeSession(routes), cfg)] == []
    [rec] = person.metadata["podcasts"]
    assert rec["email"] == "jane@harbortalk.example" and "feed" not in rec
    assert (
        rec["about"] == "Hosts Harbor Talk with Sam Roe (120 episodes, News); feed owner email jane@harbortalk.example"
    )
    cands = S._record_candidates(person, {"kind": "name", "value": "Jane Doe"}, "inv1")
    assert cands[0]["label"].startswith("Podcast: Hosts Harbor Talk") and cands[0]["url"].endswith("/id1")
    assert "podcasts" in S.SEARCHES["name"]["modules"]


FLICKR = """<script>{"personModel":{"pathAlias":"janedoe","username":"janed","realname":"Jane D\\u00f6e","nsid":"1@N0"}}
</script><meta property="og:description" content="Harbour photos.">
<p class="metadata-item joined">Joined 2009</p>
<li><span>Occupation</span><span title="Ferry engineer">Ferry engineer</span></li>
<li><span>Hometown</span><span title="Bristol">Bristol</span></li>
<li><span>Current city</span><span title="Cardiff">Cardiff</span></li>
<li><span>Website</span><span title="https://janedoe.example"><a href="https://janedoe.example">x</a></span></li>
<li><span>Instagram</span><span title="jane.photos"><a href="https://www.instagram.com/jane.photos">jane.photos</a></span></li>
"""


def test_flickr_profile():
    p = flickr_profile(FLICKR)
    assert p is not None
    assert (p["display_name"], p["location"], p["hometown"], p["created_at"]) == (
        "Jane Döe",
        "Cardiff",
        "Bristol",
        "2009",
    )
    assert p["website"] == "https://janedoe.example" and "Occupation: Ferry engineer" in p["bio"]
    assert p["links"] == [{"url": "https://www.instagram.com/jane.photos", "platform": "Instagram",
                           "handle": "jane.photos", "verified": False}]  # fmt: skip
    assert flickr_profile("<html>no profile</html>") is None
    assert "Flickr" in EXTRACTORS and PLATFORM_HOSTS["www.flickr.com"] == "Flickr"
