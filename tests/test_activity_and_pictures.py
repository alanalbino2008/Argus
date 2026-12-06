"""When accounts are active, and the same picture on two sites (1.155.0)."""

from __future__ import annotations

import io
import random

from PIL import Image, ImageDraw, ImageFilter, ImageOps

from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import activity_hours as A
from argus.intel import subjects as S
from argus.intel.avatars import DEFAULT_URL, fetch_fingerprint, fingerprint, is_default, picture_match
from argus.modules.identity.account_activity import AccountActivityModule
from tests.test_web_search_engines import Engines


def stamps(hours: list[int], per_hour: int = 3, day: int = 1) -> list[str]:
    return [f"2026-11-{day + i:02d}T{h:02d}:{10 + i:02d}:00Z" for h in hours for i in range(per_hour)]


# A UK poster: evenings mostly, a few mornings and lunchtimes, nothing overnight.
EVENINGS = stamps([18, 19, 20, 21, 22, 18, 20, 21, 7, 8, 12, 13, 15])
EVENINGS_TOO = stamps([19, 20, 21, 22, 23, 19, 20, 8, 12, 13, 16], per_hour=4, day=10)
NIGHT_SHIFT = stamps([3, 4, 5, 6, 7, 4, 5, 6, 10, 11, 15, 16, 21])  # nine hours later: someone elsewhere


# ---------------------------------------------------------------- hours of the day
def test_an_accounts_hours_quiet_stretch_and_likely_time_zone():
    p = A.profile(EVENINGS, "Bluesky public posts")
    assert p["posts"] == 39 and p["busiest_utc"][0] in (18, 20, 21)
    assert (
        p["quiet_utc"] == [0, 6] and p["likely_utc_offset"] == 1
    )  # quiet 23:00-07:00 UTC, centred: about UTC+1, give or take two
    assert p["first_post"] == "2026-11-01" and p["source"] == "Bluesky public posts"
    assert A.profile(stamps([20], per_hour=5), "x") is None  # five posts say nothing
    assert A.profile(["2026-11-01T20:00:00+05:00"] * 30, "x") is None  # not UTC: the hour would be wrong


def test_alike_hours_and_hours_apart():
    evenings, later, night = A.profile(EVENINGS, "a"), A.profile(EVENINGS_TOO, "b"), A.profile(NIGHT_SHIFT, "c")
    assert A.alike(evenings, later) >= A.ALIKE
    assert A.alike(evenings, night) <= A.UNALIKE and A.hours_apart(evenings, night) >= 6
    assert A.alike(evenings, {"hours_utc": {"20": 3}, "posts": 3}) is None  # too few to tell


def cand(cid, status, activity=None, platform="Bluesky", avatar=None, **facts):
    return {"id": cid, "key": f"profile:{cid}", "kind": "profile", "value": f"https://x.example/{cid}", "label": cid,
            "status": status, "grade": "probable", "platform": platform, "avatar_hash": avatar,
            "facts": {**facts, **({"activity": activity} if activity else {})}}  # fmt: skip


def test_the_same_hours_count_for_an_account_and_other_hours_against_it():
    candidates = {
        "mine": cand("mine", "confirmed", A.profile(EVENINGS, "GitHub public activity"), platform="GitHub"),
        "same": cand("same", "open", A.profile(EVENINGS_TOO, "Bluesky public posts")),
        "other": cand("other", "open", A.profile(NIGHT_SHIFT, "Bluesky public posts")),
        "quiet": cand("quiet", "open"),
    }
    S.rescore(candidates, {"names": ["Jane Doe"]})
    assert any("same hours of the day" in r for r in candidates["same"]["agree"])
    against = candidates["other"]["conflict"]
    assert any("other hours of the day" in r and "hours from the confirmed accounts" in r for r in against)
    assert candidates["other"]["score"] < candidates["same"]["score"]
    assert not any("hours" in r for r in candidates["quiet"]["agree"] + candidates["quiet"]["conflict"])
    # the person's own activity summary includes the confirmed account's hours and its quiet stretch
    summary = S.activity({"candidates": candidates, "known": {}})
    assert summary["samples"] >= 39 and summary["quiet_utc"] == [0, 6]


def test_a_telegram_channel_counts_as_confirmed_hours_too():
    channel = {"post_hours_utc": A.profile(EVENINGS, "x")["hours_utc"]}
    candidates = {"chan": cand("chan", "confirmed", platform="Telegram", channel=channel),
                  "same": cand("same", "open", A.profile(EVENINGS_TOO, "x"))}  # fmt: skip
    assert "same" in S.activity_reasons(candidates)[0]


async def test_activity_is_read_from_public_posts():
    feed = {
        "feed": [{"post": {"author": {"handle": "jane.bsky.social"}, "record": {"createdAt": s}}} for s in EVENINGS]
        + [
            {
                "post": {"author": {"handle": "someone.else"}, "record": {"createdAt": "2026-11-01T03:00:00Z"}},
                "reason": {"$type": "app.bsky.feed.defs#reasonRepost"},
            }
        ]
    }
    http = Engines({r"bsky": feed})
    account = Entity.create(EntityType.SOCIAL_PROFILE, "https://bsky.app/profile/jane",
                            metadata={"platform": "Bluesky", "username": "jane"})  # fmt: skip
    module = AccountActivityModule()
    assert module.can_handle(account)
    [x async for x in module.run(account, http, ScanConfig(target="jane", target_type=EntityType.USERNAME))]
    assert account.metadata["activity"]["posts"] == 39  # the repost of someone else's post is left out
    assert "actor=jane.bsky.social" in http.calls[0][1]
    assert not module.can_handle(account)  # read once
    mastodon = Entity.create(EntityType.SOCIAL_PROFILE, "https://mastodon.social/@jane",
                             metadata={"platform": "Mastodon.social"})  # fmt: skip
    http = Engines({r"lookup": {"id": "109"}, r"statuses": [{"created_at": s} for s in EVENINGS]})
    [x async for x in module.run(mastodon, http, ScanConfig(target="jane", target_type=EntityType.USERNAME))]
    assert mastodon.metadata["activity"]["posts"] == 39 and "exclude_reblogs=true" in http.calls[1][1]
    github = Entity.create(EntityType.SOCIAL_PROFILE, "https://github.com/jane", metadata={"platform": "GitHub"})
    http = Engines({r"github": [{"created_at": s} for s in stamps([9, 10])]})
    [x async for x in module.run(github, http, ScanConfig(target="jane", target_type=EntityType.USERNAME))]
    assert github.metadata["activity"] == {"posts": 6, "too_few": True}


def test_the_person_search_reads_activity():
    for kind in ("username", "email", "name", "profile"):
        assert "account_activity" in S.SEARCHES[kind]["modules"]


# ---------------------------------------------------------------- the same picture on two sites
PHOTOS: dict[int, Image.Image] = {}


def photo(seed: int) -> Image.Image:
    """A photo-like picture (noise, shapes, blur): the same one for the same seed."""
    if seed in PHOTOS:
        return PHOTOS[seed]
    rng = random.Random(seed)
    img = Image.new("RGB", (256, 256))
    img.putdata([tuple(rng.randint(0, 255) for _ in range(3)) for _ in range(256 * 256)])
    draw = ImageDraw.Draw(img)
    for _ in range(10):
        x, y = rng.randint(0, 220), rng.randint(0, 220)
        draw.ellipse([x, y, x + rng.randint(30, 120), y + rng.randint(30, 120)],
                     fill=tuple(rng.randint(0, 255) for _ in range(3)))  # fmt: skip
    PHOTOS[seed] = img.filter(ImageFilter.GaussianBlur(3))
    return PHOTOS[seed]


def hashed(img: Image.Image, quality: int = 85) -> str | None:
    out = io.BytesIO()
    img.save(out, "JPEG", quality=quality)
    return fingerprint(out.getvalue())


def test_a_flipped_copy_matches_and_a_different_photo_does_not():
    flipped = [picture_match(hashed(photo(s)), hashed(ImageOps.mirror(photo(s)).resize((120, 120)), 70))
               for s in range(12)]  # fmt: skip
    assert flipped.count("mirrored") >= 10  # a few pixels exactly as bright as their neighbour can spoil one
    assert picture_match(hashed(photo(1)), hashed(photo(1).resize((96, 96)))) == "same"
    others = [hashed(photo(s)) for s in range(20, 40)]
    assert not any(picture_match(a, b) for i, a in enumerate(others) for b in others[i + 1 :])


def test_default_pictures_never_match():
    assert is_default("14284c8696cc0f03") and is_default("38c4d1f4d4e87979")  # Gravatar, Reddit
    assert picture_match("4c327169713369c4", "4c327069713369c4") is None  # X's default at two sizes
    for url in ("https://abs.twimg.com/sticky/default_profile_images/default_profile_400x400.png",
                "https://www.gravatar.com/avatar/abc?d=mp&s=200", "https://mastodon.social/avatars/original/missing.png",
                "https://www.redditstatic.com/avatars/defaults/v2/avatar_default_3.png"):  # fmt: skip
        assert DEFAULT_URL.search(url)
    assert not DEFAULT_URL.search("https://avatars.githubusercontent.com/u/123?v=4")


async def test_a_default_picture_is_not_even_downloaded():
    http = Engines({r".": b""})
    assert await fetch_fingerprint(http, "https://www.gravatar.com/avatar/abc?d=mp") is None
    assert http.calls == []


def test_pictures_are_compared_only_across_sites():
    same = hashed(photo(3))
    flipped = hashed(ImageOps.mirror(photo(3)))
    a = cand("a", "confirmed", platform="Instagram", avatar=same)
    b = cand("b", "open", platform="Instagram", avatar=same)  # one site: maybe both its default
    c = cand("c", "open", platform="X", avatar=flipped)
    assert "the same profile picture" not in S._pair_reasons(a, b)
    assert S._pair_reasons(a, c)[0] == "the same profile picture, flipped"
    reasons = S.cluster_reasons({"candidates": {"a": a, "b": b, "c": c}})
    assert "c" in reasons and "b" not in reasons
