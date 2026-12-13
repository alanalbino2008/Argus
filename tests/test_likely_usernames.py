"""1.183.0: usernames the person probably uses, offered as suggestions and graded possible when accepted."""

from __future__ import annotations

from argus.intel import likely_usernames as LU
from argus.intel import subjects as S
from tests.test_subjects import create, sj, wait  # noqa: F401  (fixture)


def test_website_names():
    assert LU.website_handle("https://janeroe.dev/about") == "janeroe"
    assert LU.website_handle("https://www.janeroe.co.uk") == "janeroe"
    assert LU.website_handle("https://jroe.github.io/") == "jroe"
    assert LU.website_handle("https://github.io") is None
    assert LU.website_handle("https://blog.example.com") == "example"
    assert LU.website_handle("https://linktr.ee/jroe") is None  # a link page, not their site


def test_guesses_order_and_what_is_skipped():
    data = {
        "known": {"names": ["Jane Roe"], "birth_year": 1984, "usernames": ["jroe"], "emails": ["janeroe84@mail.test"],
                  "websites": ["https://roeworks.dev"], "profiles": ["https://github.com/jane-roe"]},
        "candidates": {
            "a": {"kind": "profile", "status": "open", "url": "https://reddit.com/user/starling9", "platform": "Reddit"},
            "b": {"kind": "profile", "status": "open", "url": "https://x.com/starling9", "platform": "X"},
            "c": {"kind": "profile", "status": "rejected", "url": "https://twitch.tv/ghost", "platform": "Twitch"},
            "d": {"kind": "profile", "status": "open", "url": "https://twitch.tv/ghost", "platform": "Twitch"},
        },
    }  # fmt: skip
    found = LU.guesses(data)
    values = [g["value"] for g in found]
    assert values[0] == "starling9" and "2 accounts" in found[0]["why"] and found[0]["basis"] == "found"
    assert values[1] == "roeworks" and found[1]["basis"] == "website"
    assert "ghost" not in values  # one site only
    assert "jroe" not in values and "janeroe84" not in values and "jane-roe" not in values  # searched already
    assert {"janeroe", "jane.roe", "janeroe1984"} <= set(values)
    assert next(g for g in found if g["value"] == "janeroe1984")["why"].endswith("and the year of birth")
    s = LU.suggestion(found[0])
    assert s["via"] == "guess" and s["field"] == "usernames" and s["candidate"] is None


def test_guessed_searches_are_marked_and_graded_possible():
    known = {"usernames": ["jdoe", "darkstar84"]}
    steps = {s["value"]: s for s in S.searches(known, set(), None, {"darkstar84"})}
    assert steps["darkstar84"]["guessed"] and steps["darkstar84"]["origin"] == "a guessed username"
    assert "guessed" not in steps["jdoe"]
    found = S.mark_guessed([{"grade": "strong", "facts": {}}, {"grade": "verified"}])
    assert [f["grade"] for f in found] == ["possible", "verified"] and found[0]["facts"]["guessed"]


def test_guess_accept_search_and_forget(sj):  # noqa: F811
    c, _scans, case_id = sj
    known = {"names": ["Jane Doe"], "birth_year": 1984, "websites": ["https://janed84.github.io"]}
    sid = create(c, case_id, known=known).json()["id"]
    path = f"/api/cases/{case_id}/subjects/{sid}"
    r = c.post(f"{path}/usernames/guess")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["usernames_guessed"] >= 4
    guess = next(x for x in body["suggestions"] if x["value"] == "janed84")
    assert guess["via"] == "guess" and "website" in guess["why"]
    assert c.post(f"{path}/usernames/guess").json()["usernames_guessed"] == 0  # pending ones are not offered twice

    r = c.post(f"{path}/suggestions/accept", json={"ids": [guess["id"]], "search": True})
    assert r.status_code == 200, r.text
    subject = wait(c, case_id, sid)
    assert "janed84" in subject["known"]["usernames"]
    tw = next(x for x in subject["candidates"] if x["value"] == "https://twitter.com/janed84")
    assert tw["grade"] == "possible" and tw["facts"].get("guessed")

    # Removing the username from the known details forgets that it was a guess.
    assert c.put(path, json={"known": {**known, "usernames": []}}).status_code == 200
    again = c.put(path, json={"known": {**known, "usernames": ["janed84"]}})
    assert again.status_code == 200
