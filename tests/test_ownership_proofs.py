"""1.181.0: accounts proven to belong together (Keybase looked up backwards, Bluesky domain handles)."""

from __future__ import annotations

from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import subjects as S
from argus.modules.identity.ownership_proofs import OwnershipProofsModule, keybase_user
from tests.test_modules_offline import FakeResponse, FakeSession

E = EntityType
KEYBASE = {"status": {"code": 0}, "them": [{
    "basics": {"username": "janed"},
    "profile": {"full_name": "Jane Doe", "location": "Leeds", "bio": "Engineer"},
    "public_keys": {"primary": {"key_fingerprint": "abcd1234abcd1234abcd1234abcd1234abcd1234"}},
    "proofs_summary": {"all": [
        {"proof_type": "github", "nametag": "jdoe"},
        {"proof_type": "twitter", "nametag": "janedoe_tw"},
        {"proof_type": "dns", "nametag": "janedoe.dev", "service_url": "https://janedoe.dev"},
    ]},
}]}  # fmt: skip


async def run(entity, session):
    cfg = ScanConfig(target=entity.value, target_type=entity.type)
    items = [x async for x in OwnershipProofsModule().run(entity, session, cfg)]
    return [x for x in items if isinstance(x, Entity)], session


def test_keybase_answer():
    u = keybase_user(KEYBASE)
    assert u["username"] == "janed" and u["fingerprint"].startswith("ABCD")
    assert [p["url"] for p in u["proofs"]] == [
        "https://github.com/jdoe",
        "https://x.com/janedoe_tw",
        "https://janedoe.dev",
    ]
    assert keybase_user({"them": [None]}) is None


async def test_from_a_known_profile_the_proofs_are_verified():
    session = FakeSession({r"keybase\.io/.*github=jdoe": FakeResponse(200, KEYBASE)})
    found, s = await run(Entity.create(E.SOCIAL_PROFILE, "https://github.com/jdoe"), session)
    assert s.requested == [
        "https://keybase.io/_/api/1.0/user/lookup.json?github=jdoe&fields=basics,profile,proofs_summary,public_keys"
    ]
    urls = {e.value: e for e in found}
    assert {"https://keybase.io/janed", "https://x.com/janedoe_tw", "https://janedoe.dev"} <= set(urls)
    assert all(e.metadata.get("verified") for e in found)
    assert S._grade(urls["https://x.com/janedoe_tw"], "profile") == "verified"
    assert urls["https://keybase.io/janed"].metadata["pgp_fingerprint"].startswith("ABCD")


async def test_from_a_bare_username_the_proofs_are_not_verified():
    session = FakeSession({r"keybase\.io/.*twitter=jdoe": FakeResponse(200, KEYBASE)})
    found, s = await run(Entity.create(E.USERNAME, "jdoe"), session)
    assert len(s.requested) == 4  # tried as a GitHub, X, Reddit and Hacker News name
    assert found and not any(e.metadata.get("verified") for e in found)
    kb = next(e for e in found if e.value == "https://keybase.io/janed")
    assert S._grade(kb, "profile") != "verified"


async def test_a_website_used_as_a_bluesky_handle():
    session = FakeSession({
        r"resolveHandle\?handle=janedoe\.dev": FakeResponse(200, {"did": "did:plc:abc"}),
        r"getProfile\?actor=janedoe\.dev": FakeResponse(200, {"displayName": "Jane Doe", "description": "hi"}),
    })  # fmt: skip
    found, _ = await run(Entity.create(E.DOMAIN, "janedoe.dev"), session)
    bsky = next(e for e in found if e.value == "https://bsky.app/profile/janedoe.dev")
    assert bsky.metadata["verified"] and bsky.metadata["did"] == "did:plc:abc"
    nothing, _ = await run(Entity.create(E.DOMAIN, "other.example"), FakeSession({}))
    assert nothing == []


def test_it_is_searched_from_usernames_profiles_and_websites():
    for kind in ("username", "profile", "website"):
        assert "ownership_proofs" in S.SEARCHES[kind]["modules"]
