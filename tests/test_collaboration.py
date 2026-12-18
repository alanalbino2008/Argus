"""Working together on a case (1.235.0): comments and @mentions, the inbox, who has the case open, the activity feed."""

from __future__ import annotations

import threading
import time
from datetime import timedelta

import pytest

from argus.storage.collab_repo import ACTIVITY, excerpt


@pytest.fixture
def client(make_client):
    return make_client(monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false")


def _user(client, email: str, role: str = "analyst", name: str | None = None) -> dict:
    users, workspaces = client.app.state.users, client.app.state.workspaces

    async def make():
        user = await users.upsert_from_login(issuer="https://idp.example", subject=email, email=email,
                                             name=name or email, role="viewer", role_from_idp=False)  # fmt: skip
        ws = await workspaces.get("default")
        await workspaces.set_member(ws["id"], user["id"], role, "test")
        token = await users.create_session(user["id"], timedelta(hours=1), None, None)
        return {**user, "token": token}

    user = client.portal.call(make)
    user["h"] = {"Authorization": "", "Cookie": f"argus_session={user['token']}", "Origin": "http://testserver"}
    return user


@pytest.fixture
def team(client):
    return {
        "ana": _user(client, "ana@example.org", name="Ana Lyst"),
        "ben": _user(client, "ben@example.org", name="Ben Field"),
        "vic": _user(client, "vic@example.org", "viewer", name="Vic Ewer"),
        "out": _user(client, "out@example.org", name="Out Sider"),
    }


def _case(client, who, **extra):
    body = {"title": "Fake charity", "purpose": "Investigating a fake charity fundraising online", "confirmed": True}
    res = client.post("/api/cases", json={**body, **extra}, headers=who["h"])
    assert res.status_code == 201, res.text
    return res.json()


def test_comments_mentions_replies_and_the_inbox(client, team):
    ana, ben, vic = team["ana"], team["ben"], team["vic"]
    case = _case(client, ana)
    url = f"/api/cases/{case['id']}/comments"
    people = client.get(f"/api/cases/{case['id']}/people", headers=ben["h"]).json()["people"]
    assert {p["id"] for p in people} >= {"ana@example.org", "ben@example.org", "vic@example.org"}
    assert {p["name"] for p in people} >= {"Ana Lyst", "Ben Field"}

    item = client.post(f"/api/cases/{case['id']}/items", headers=ana["h"],
                       json={"kind": "entity", "data": {"type": "person", "value": "Jane Roe"}}).json()  # fmt: skip
    first = client.post(url, headers=ana["h"], json={"target_type": "item", "target_id": item["id"],
                                                     "body": "@Ben Field can you check her company filings?",
                                                     "mentions": ["ben@example.org"]})  # fmt: skip
    assert first.status_code == 201, first.text
    first = first.json()
    assert first["target"] == {"type": "item", "id": item["id"]} and first["notified"] == ["ben@example.org"]

    # Ben's inbox: one unread mention, with the case's title; reading the case's comments marks it read
    box = client.get("/api/inbox", headers=ben["h"]).json()
    assert box["unread"] == 1 and box["notifications"][0]["kind"] == "mention"
    assert (
        box["notifications"][0]["case_title"] == "Fake charity"
        and "company filings" in box["notifications"][0]["excerpt"]
    )
    assert client.get("/api/inbox", headers=ana["h"]).json()["unread"] == 0  # no notice for mentioning yourself

    # a reply takes its parent's target; the author of the thread hears about it
    reply = client.post(url, headers=ben["h"], json={"parent_id": first["id"], "body": "On it."}).json()
    assert reply["parent_id"] == first["id"] and reply["target"] == first["target"]
    assert reply["notified"] == ["ana@example.org"]
    deeper = client.post(url, headers=ana["h"], json={"parent_id": reply["id"], "body": "Thanks"}).json()
    assert deeper["parent_id"] == first["id"]  # one level of replies

    assert client.get(url, headers=ben["h"]).status_code == 200
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 2  # the mention and a reply: loaded, not seen
    listed = client.get(url, params={"seen": "true"}, headers=ben["h"]).json()
    assert [c["id"] for c in listed["comments"]] == [first["id"], reply["id"], deeper["id"]]
    assert listed["names"]["ana@example.org"] == "Ana Lyst" and listed["can_write"] is True
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 0  # read by opening the comments

    # viewers read but don't write; mentions must be people who can open the case; targets must be in the case
    assert client.get(url, headers=vic["h"]).json()["can_write"] is False
    assert client.post(url, headers=vic["h"], json={"body": "hello"}).status_code == 403
    assert (
        client.post(url, headers=ana["h"], json={"body": "hi", "mentions": ["nobody@example.org"]}).status_code == 422
    )
    assert client.post(url, headers=ana["h"], json={"body": "   "}).status_code == 422
    assert (
        client.post(
            url, headers=ana["h"], json={"target_type": "item", "target_id": "item_nope", "body": "x"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            url, headers=ana["h"], json={"target_type": "capture", "target_id": "ev_nope", "body": "x"}
        ).status_code
        == 404
    )
    assert client.post(url, headers=ana["h"], json={"parent_id": "cm_nope", "body": "x"}).status_code == 404

    # read all, and the audit trail records comments without their text
    client.post(url, headers=ana["h"], json={"body": "@Vic Ewer FYI", "mentions": ["vic@example.org"]})
    assert client.post("/api/inbox/read", headers=vic["h"], json={}).json()["marked"] == 1
    events = [e for e in client.get("/api/audit?limit=50").json() if e["action"] == "case.comment"]
    assert events and all("body" not in e["details"] and "FYI" not in str(e["details"]) for e in events)


def test_restricted_cases_keep_their_comments_and_people_private(client, team):
    ana, ben, out = team["ana"], team["ben"], team["out"]
    case = _case(client, ana, restricted=True, members=["ben@example.org"])
    url = f"/api/cases/{case['id']}/comments"
    people = {p["id"] for p in client.get(f"/api/cases/{case['id']}/people", headers=ana["h"]).json()["people"]}
    assert people == {"ana@example.org", "ben@example.org"}
    for path in ("comments", "people", "live", "activity"):
        assert client.get(f"/api/cases/{case['id']}/{path}", headers=out["h"]).status_code == 404
    assert client.post(url, headers=out["h"], json={"body": "let me in"}).status_code == 404
    # someone the case isn't shared with can't be @mentioned in it
    assert client.post(url, headers=ana["h"], json={"body": "x", "mentions": ["out@example.org"]}).status_code == 422
    client.post(url, headers=ana["h"], json={"body": "@Ben", "mentions": ["ben@example.org"]})
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 1
    # once the case is no longer shared with Ben, its notifications disappear from his inbox
    assert client.patch(f"/api/cases/{case['id']}", headers=ana["h"], json={"members": []}).status_code == 200
    box = client.get("/api/inbox", headers=ben["h"]).json()
    assert box == {"notifications": [], "unread": 0}


def test_only_the_author_edits_and_threads_resolve_and_reopen(client, team):
    ana, ben = team["ana"], team["ben"]
    case = _case(client, ana)
    url = f"/api/cases/{case['id']}/comments"
    top = client.post(url, headers=ana["h"], json={"body": "Is this the same person?"}).json()
    assert client.patch(f"{url}/{top['id']}", headers=ben["h"], json={"body": "hijack"}).status_code == 403
    edited = client.patch(f"{url}/{top['id']}", headers=ana["h"],
                          json={"body": "Is this the same person, @Ben Field?", "mentions": ["ben@example.org"]})  # fmt: skip
    assert edited.status_code == 200 and edited.json()["edited_at"] and edited.json()["mentions"] == ["ben@example.org"]
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 1  # newly mentioned by the edit

    reply = client.post(url, headers=ben["h"], json={"parent_id": top["id"], "body": "Yes, same address."}).json()
    resolved = client.patch(f"{url}/{top['id']}", headers=ben["h"], json={"resolved": True}).json()
    assert resolved["resolved_by"] == "ben@example.org"
    assert client.patch(f"{url}/{reply['id']}", headers=ben["h"], json={"resolved": True}).status_code == 422
    client.post(url, headers=ana["h"], json={"parent_id": top["id"], "body": "Wait, the dates differ."})
    assert (
        next(c for c in client.get(url, headers=ana["h"]).json()["comments"] if c["id"] == top["id"])["resolved_at"]
        is None
    )

    # delete: the author, or an administrator; the text goes, the place in the thread stays
    assert client.delete(f"{url}/{top['id']}", headers=ben["h"]).status_code == 403
    assert client.delete(f"{url}/{reply['id']}", headers=ben["h"]).status_code == 204
    gone = next(c for c in client.get(url, headers=ana["h"]).json()["comments"] if c["id"] == reply["id"])
    assert gone["deleted"] is True and gone["body"] == ""
    assert client.delete(f"{url}/{top['id']}").status_code == 204  # the workspace's admin key
    assert client.patch(f"{url}/{top['id']}", headers=ana["h"], json={"body": "again"}).status_code == 404


def test_presence_and_versions(client, team):
    ana, ben = team["ana"], team["ben"]
    case = _case(client, ana)
    live = f"/api/cases/{case['id']}/live"
    first = client.get(live, params={"tab": "chart"}, headers=ana["h"]).json()
    assert [(v["who"], v["tab"], v["you"]) for v in first["viewers"]] == [("ana@example.org", "chart", True)]
    seen = client.get(live, params={"tab": "map"}, headers=ben["h"]).json()
    assert {(v["name"], v["tab"]) for v in seen["viewers"]} == {("Ana Lyst", "chart"), ("Ben Field", "map")}
    assert (
        client.get(live, params={"tab": "../../etc"}, headers=ben["h"])
        .json()["signature"]
        .endswith("ben@example.org@other")
    )

    before = client.get(live, headers=ana["h"]).json()
    client.post(
        f"/api/cases/{case['id']}/items", headers=ben["h"], json={"kind": "note", "body": "A lead", "title": "Lead"}
    )
    after_item = client.get(live, headers=ana["h"]).json()
    assert after_item["case_version"] != before["case_version"]
    assert after_item["comments_version"] == before["comments_version"]
    client.post(f"/api/cases/{case['id']}/comments", headers=ben["h"], json={"body": "Look at the new note"})
    assert client.get(live, headers=ana["h"]).json()["comments_version"] != before["comments_version"]

    assert client.delete(live, headers=ben["h"]).status_code == 204
    assert [v["who"] for v in client.get(live, headers=ana["h"]).json()["viewers"]] == ["ana@example.org"]


def test_the_live_poll_answers_as_soon_as_the_case_changes(client, team):
    ana, ben = team["ana"], team["ben"]
    case = _case(client, ana)
    live = f"/api/cases/{case['id']}/live"
    state = client.get(live, params={"tab": "table"}, headers=ana["h"]).json()
    client.get(live, params={"tab": "table"}, headers=ben["h"])
    state = client.get(live, params={"tab": "table"}, headers=ana["h"]).json()
    params = {"tab": "table", "wait": 20, "case_version": state["case_version"],
              "comments_version": state["comments_version"],
              "board_version": state["board_version"], "viewers": state["signature"]}  # fmt: skip
    out: dict = {}

    def poll():
        started = time.monotonic()
        out["state"] = client.get(live, params=params, headers=ana["h"]).json()
        out["took"] = time.monotonic() - started

    thread = threading.Thread(target=poll)
    thread.start()
    time.sleep(0.5)
    client.post(f"/api/cases/{case['id']}/comments", headers=ben["h"], json={"body": "New lead in the table"})
    thread.join(15)
    assert not thread.is_alive() and out["took"] < 10
    assert out["state"]["comments_version"] != state["comments_version"]


def test_the_activity_feed_uses_fixed_words(client, team):
    ana, ben = team["ana"], team["ben"]
    case = _case(client, ana)
    items = f"/api/cases/{case['id']}/items"
    jane = client.post(
        items, headers=ana["h"], json={"kind": "entity", "data": {"type": "person", "value": "Jane Roe"}}
    ).json()
    child = client.post(items, headers=ana["h"], json={"kind": "entity", "data": {"type": "person", "value": "Kid Roe",
                                                                                  "protected": True}}).json()  # fmt: skip
    client.patch(f"/api/cases/{case['id']}", headers=ana["h"], json={"summary": "secret summary words"})
    client.post(f"/api/cases/{case['id']}/comments", headers=ben["h"],
                json={"target_type": "item", "target_id": jane["id"], "body": "Her charity number is fake"})  # fmt: skip
    client.post(items, headers=ana["h"], json={"kind": "link", "data": {"from": jane["id"], "to": child["id"],
                                                                     "relation": "parent"}})  # fmt: skip
    linked = client.get(f"/api/cases/{case['id']}/activity", headers=ben["h"]).json()["activity"]
    assert "added a link between “Jane Roe” and a protected person" in [e["text"] for e in linked]
    assert not any("Kid Roe" in str(e) for e in linked)
    client.delete(f"{items}/{child['id']}", headers=ana["h"])
    feed = client.get(f"/api/cases/{case['id']}/activity", headers=ben["h"]).json()["activity"]
    texts = [(e["name"], e["text"]) for e in feed]
    assert ("Ana Lyst", "added an entity “Jane Roe”") in texts
    assert ("Ana Lyst", "changed the case details") in texts and ("Ana Lyst", "removed an item") in texts
    assert ("Ben Field", "commented on an entity “Jane Roe”") in texts
    assert ("Ana Lyst", "opened the case") in texts
    assert not any("Kid Roe" in str(e) for e in feed)  # a protected person is never named
    assert "secret summary words" not in str(feed)  # nothing from the audit entries' details
    assert all(e["text"] in ACTIVITY.values() for e in feed if e["kind"] == "action")
    assert [e["at"] for e in feed] == sorted((e["at"] for e in feed), reverse=True)
    comment = next(e for e in feed if e["kind"] == "comment")
    assert comment["ref"] == {"type": "item", "id": jane["id"]} and comment["excerpt"] == "Her charity number is fake"


def test_excerpts_are_short_and_on_one_line():
    assert excerpt("one\n\ntwo   three") == "one two three"
    long = excerpt("word " * 200)
    assert len(long) <= 280 and long.endswith("…")
