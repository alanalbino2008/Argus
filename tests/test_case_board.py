"""The case board (1.236.0): leads and tasks as cards, moved between columns, given to people, with due dates."""

from __future__ import annotations

from tests.test_collaboration import _case, client, team  # noqa: F401 - shared fixtures


def test_cards_are_added_given_and_moved(client, team):  # noqa: F811
    ana, ben, vic = team["ana"], team["ben"], team["vic"]
    case = _case(client, ana)
    url = f"/api/cases/{case['id']}/board"
    jane = client.post(f"/api/cases/{case['id']}/items", headers=ana["h"],
                       json={"kind": "entity", "data": {"type": "person", "value": "Jane Roe"}}).json()  # fmt: skip
    lead = client.post(url, headers=ana["h"], json={"kind": "lead", "title": "  Her   charity's bank  ",
                                                    "assignee": "ben@example.org", "due_on": "2027-01-31",
                                                    "target_type": "item", "target_id": jane["id"]})  # fmt: skip
    assert lead.status_code == 201, lead.text
    lead = lead.json()
    assert lead["title"] == "Her charity's bank" and lead["status"] == "todo" and lead["position"] == 1
    assert lead["about"] == {"type": "item", "id": jane["id"]} and lead["due_on"] == "2027-01-31"
    box = client.get("/api/inbox", headers=ben["h"]).json()
    assert box["unread"] == 1 and box["notifications"][0]["kind"] == "assigned"
    assert box["notifications"][0]["excerpt"] == "Her charity's bank"

    second = client.post(url, headers=ana["h"], json={"title": "Ask the regulator"}).json()
    third = client.post(url, headers=ana["h"], json={"title": "Find the trustees"}).json()
    assert [t["position"] for t in (second, third)] == [2, 3]

    # move to the top of the column, then to "In progress"
    moved = client.patch(f"{url}/{third['id']}", headers=ben["h"], json={"index": 0}).json()
    board = client.get(url, headers=vic["h"]).json()
    assert [t["title"] for t in board["tasks"] if t["status"] == "todo"] == [
        "Find the trustees", "Her charity's bank", "Ask the regulator"]  # fmt: skip
    assert moved["position"] == 1 and board["can_write"] is False and board["names"]["ben@example.org"] == "Ben Field"
    doing = client.patch(f"{url}/{lead['id']}", headers=ben["h"], json={"status": "doing"}).json()
    assert doing["status"] == "doing" and doing["position"] == 1
    done = client.patch(f"{url}/{lead['id']}", headers=ben["h"], json={"status": "done"}).json()
    assert done["done_at"] is not None
    reopened = client.patch(f"{url}/{lead['id']}", headers=ben["h"], json={"status": "todo", "index": 1}).json()
    assert reopened["done_at"] is None
    assert [t["title"] for t in client.get(url, headers=ana["h"]).json()["tasks"] if t["status"] == "todo"] == [
        "Find the trustees", "Her charity's bank", "Ask the regulator"]  # fmt: skip

    # edits: clearing the date, the person and what it is about
    cleared = client.patch(f"{url}/{lead['id']}", headers=ana["h"],
                           json={"due_on": "", "assignee": "", "target_id": ""}).json()  # fmt: skip
    assert cleared["due_on"] is None and cleared["assignee"] is None and cleared["about"] is None
    # giving it to Ana herself sends no notification; to Ben again, one more
    client.patch(f"{url}/{lead['id']}", headers=ana["h"], json={"assignee": "ana@example.org"})
    assert client.get("/api/inbox", headers=ana["h"]).json()["unread"] == 0
    client.patch(f"{url}/{lead['id']}", headers=ana["h"], json={"assignee": "ben@example.org"})
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 2
    client.get(url, headers=ben["h"])  # Ben looks at the board
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 0
    client.patch(f"{url}/{lead['id']}", headers=ana["h"], json={"assignee": "ana@example.org"})
    client.patch(f"{url}/{lead['id']}", headers=ana["h"], json={"assignee": "ben@example.org"})
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 1

    # removing a card takes its notifications with it
    assert client.delete(f"{url}/{lead['id']}", headers=ana["h"]).status_code == 204
    assert client.get("/api/inbox", headers=ben["h"]).json()["unread"] == 0
    assert client.delete(f"{url}/{lead['id']}", headers=ana["h"]).status_code == 404

    feed = [e["text"] for e in client.get(f"/api/cases/{case['id']}/activity", headers=ana["h"]).json()["activity"]]
    assert "added a task to the board: “Ask the regulator”" in feed
    assert {"moved a card on the board", "edited a card on the board", "removed a card from the board"} <= set(feed)


def test_board_checks(client, team):  # noqa: F811
    ana, vic, out = team["ana"], team["vic"], team["out"]
    case = _case(client, ana, restricted=True, members=["vic@example.org"])
    url = f"/api/cases/{case['id']}/board"
    assert client.post(url, headers=vic["h"], json={"title": "x"}).status_code == 403  # viewers read only
    assert client.get(url, headers=out["h"]).status_code == 404  # restricted: invisible
    assert client.post(url, headers=ana["h"], json={"title": "   "}).status_code == 422
    assert client.post(url, headers=ana["h"], json={"title": "x", "due_on": "31/01/2027"}).status_code == 422
    assert client.post(url, headers=ana["h"], json={"title": "x", "due_on": "2027-02-30"}).status_code == 422
    assert client.post(url, headers=ana["h"], json={"title": "x", "assignee": "out@example.org"}).status_code == 422
    assert client.post(url, headers=ana["h"], json={"title": "x", "target_type": "item",
                                                    "target_id": "item_nope"}).status_code == 404  # fmt: skip
    card = client.post(url, headers=ana["h"], json={"title": "Check the lease", "assignee": "vic@example.org"}).json()
    assert client.patch(f"{url}/{card['id']}", headers=ana["h"], json={}).status_code == 422
    assert client.patch(f"{url}/{card['id']}", headers=ana["h"], json={"status": "lost"}).status_code == 422
    assert client.patch(f"{url}/tk_nope", headers=ana["h"], json={"status": "done"}).status_code == 404


def test_the_live_poll_hears_the_board(client, team):  # noqa: F811
    ana = team["ana"]
    case = _case(client, ana)
    live = f"/api/cases/{case['id']}/live"
    before = client.get(live, headers=ana["h"]).json()
    client.post(f"/api/cases/{case['id']}/board", headers=ana["h"], json={"title": "Pull the accounts"})
    after = client.get(live, headers=ana["h"]).json()
    assert after["board_version"] != before["board_version"] and after["case_version"] == before["case_version"]
