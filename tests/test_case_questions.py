"""Competing hypotheses in a case (1.237.0): questions with their answers, evidence and ratings, saved with a version
check so two people's changes never silently overwrite each other."""

from __future__ import annotations

from tests.test_collaboration import _case, client, team  # noqa: F401 - shared fixtures


def _question(api, who, case_id, **extra):
    body = {"question": "  Who  sent the invoices?  ",
            "hypotheses": [{"id": "h1", "text": "The director"}, {"id": "h2", "text": "An outside fraudster"}],
            "evidence": [{"id": "e1", "text": "Invoices came from the director's laptop", "credibility": "high"},
                         {"id": "e2", "text": "The bank account is abroad", "relevance": "low"}]}  # fmt: skip
    body.update(extra)
    return api.post(f"/api/cases/{case_id}/questions", headers=who["h"], json=body)


def test_a_question_is_weighed_and_concluded(client, team):  # noqa: F811
    ana, ben, vic = team["ana"], team["ben"], team["vic"]
    case = _case(client, ana)
    made = _question(client, ana, case["id"])
    assert made.status_code == 201, made.text
    q = made.json()
    url = f"/api/cases/{case['id']}/questions/{q['id']}"
    assert q["question"] == "Who sent the invoices?" and q["version"] == 1 and q["status"] == "open"
    assert q["evidence"][1]["credibility"] == "medium" and q["evidence"][1]["relevance"] == "low"
    assert q["analysis"]["leading"] == [] and q["analysis"]["unrated"] == 4

    # two people rate cells at the same time: both land
    a = client.patch(url, headers=ana["h"], json={"cells": {"e1:h1": "C", "e1:h2": "II"}})
    b = client.patch(url, headers=ben["h"], json={"cells": {"e2:h1": "N", "e2:h2": "C"}})
    assert a.status_code == 200 and b.status_code == 200, (a.text, b.text)
    now = b.json()
    assert now["ratings"] == {"e1:h1": "C", "e1:h2": "II", "e2:h1": "N", "e2:h2": "C"} and now["version"] == 3
    assert now["analysis"]["leading"] == ["h1"] and now["analysis"]["rests_on"] == ["e1"]
    assert now["analysis"]["diagnostic"] == {"e1": True, "e2": True}
    # NA clears a cell; ratings for rows that don't exist are dropped
    cleared = client.patch(url, headers=ana["h"], json={"cells": {"e2:h1": "NA", "e9:h1": "C"}}).json()
    assert "e2:h1" not in cleared["ratings"] and "e9:h1" not in cleared["ratings"]

    # structural edits need the version they were made to
    assert client.patch(url, headers=ana["h"], json={"question": "Changed"}).status_code == 422
    stale = client.patch(url, headers=ben["h"], json={"version": 1, "hypotheses": [
        {"id": "h1", "text": "The director"}, {"id": "h2", "text": "An outside fraudster"},
        {"id": "h3", "text": "The bookkeeper"}]})  # fmt: skip
    assert stale.status_code == 409
    assert stale.json()["detail"]["current"]["version"] == cleared["version"]
    fresh = client.patch(url, headers=ben["h"], json={"version": cleared["version"], "hypotheses": [
        {"id": "h1", "text": "The director"}, {"id": "h3", "text": "The bookkeeper"}]}).json()  # fmt: skip
    # removing an answer removes its ratings
    assert [h["id"] for h in fresh["hypotheses"]] == ["h1", "h3"]
    assert all(not k.endswith(":h2") for k in fresh["ratings"])

    # evidence can point at something in the case, which must be there
    jane = client.post(f"/api/cases/{case['id']}/items", headers=ana["h"],
                       json={"kind": "entity", "data": {"type": "person", "value": "Jane Roe"}}).json()  # fmt: skip
    rows = [*fresh["evidence"], {"id": "e3", "text": "Jane signed off", "ref": {"type": "item", "id": jane["id"]}}]
    pointed = client.patch(url, headers=ana["h"], json={"version": fresh["version"], "evidence": rows})
    assert pointed.status_code == 200, pointed.text
    assert pointed.json()["evidence"][2]["ref"] == {"type": "item", "id": jane["id"]}
    bad = [*rows, {"id": "e4", "text": "Nothing", "ref": {"type": "item", "id": "it_missing"}}]
    assert client.patch(url, headers=ana["h"],
                        json={"version": pointed.json()["version"], "evidence": bad}).status_code == 404  # fmt: skip
    # a saved pointer to an item that was later removed doesn't lock the question
    assert client.delete(f"/api/cases/{case['id']}/items/{jane['id']}", headers=ana["h"]).status_code == 204
    kept = client.patch(url, headers=ana["h"], json={"version": pointed.json()["version"], "evidence": rows})
    assert kept.status_code == 200, kept.text

    # viewers read but don't write; concluding is in the activity feed in fixed words
    listed = client.get(f"/api/cases/{case['id']}/questions", headers=vic["h"]).json()
    assert listed["can_write"] is False and listed["questions"][0]["id"] == q["id"]
    assert client.patch(url, headers=vic["h"], json={"cells": {"e1:h1": "I"}}).status_code == 403
    done = client.patch(url, headers=ana["h"], json={"version": kept.json()["version"], "status": "concluded",
                                                     "conclusion": " The director, most likely. "}).json()  # fmt: skip
    assert done["status"] == "concluded" and done["conclusion"] == "The director, most likely."
    feed = client.get(f"/api/cases/{case['id']}/activity", headers=ana["h"]).json()["activity"]
    texts = [e["text"] for e in feed]
    assert texts.count("changed a question's answers or evidence") == 3  # cell ratings stay out of the feed
    assert "concluded a question" in texts and "asked a question to weigh: “Who sent the invoices?”" in texts
    assert not any("director" in t for t in texts if t != "asked a question to weigh: “Who sent the invoices?”")

    # the live poll notices questions too
    live = client.get(f"/api/cases/{case['id']}/live", headers=ana["h"]).json()
    client.patch(url, headers=ben["h"], json={"cells": {"e1:h3": "I"}})
    assert (
        client.get(f"/api/cases/{case['id']}/live", headers=ana["h"]).json()["board_version"] != live["board_version"]
    )

    assert client.delete(url, headers=vic["h"]).status_code == 403
    assert client.delete(url, headers=ana["h"]).status_code == 204
    assert client.get(url, headers=ana["h"]).status_code == 404


def test_question_limits_and_private_cases(client, team):  # noqa: F811
    ana, out = team["ana"], team["out"]
    case = _case(client, ana, restricted=True)
    assert _question(client, ana, case["id"], question="   ").status_code == 422
    many = [{"id": f"h{n}", "text": f"Answer {n}"} for n in range(13)]
    assert _question(client, ana, case["id"], hypotheses=many).status_code == 422
    assert (
        _question(client, ana, case["id"], evidence=[{"id": "e1", "text": "x", "credibility": "huge"}]).status_code
        == 422
    )
    q = _question(client, ana, case["id"]).json()
    # a restricted case's questions are invisible to people outside it
    assert client.get(f"/api/cases/{case['id']}/questions", headers=out["h"]).status_code == 404
    assert client.patch(f"/api/cases/{case['id']}/questions/{q['id']}", headers=out["h"],
                        json={"cells": {"e1:h1": "C"}}).status_code == 404  # fmt: skip
    # and another case's id doesn't reach it
    other = _case(client, ana)
    assert client.get(f"/api/cases/{other['id']}/questions/{q['id']}", headers=ana["h"]).status_code == 404
    assert client.patch(f"/api/cases/{case['id']}/questions/{q['id']}", headers=ana["h"], json={}).status_code == 422


def test_cells_rated_at_the_same_moment_all_land(client, team):  # noqa: F811
    """SQLite has no row locks: without the compare-and-swap, two of these would read the same ratings and one
    would overwrite the other."""
    from concurrent.futures import ThreadPoolExecutor

    ana, ben = team["ana"], team["ben"]
    case = _case(client, ana)
    hypotheses = [{"id": f"h{n}", "text": f"Answer {n}"} for n in range(1, 5)]
    evidence = [{"id": f"e{n}", "text": f"Fact {n}"} for n in range(1, 5)]
    q = _question(client, ana, case["id"], hypotheses=hypotheses, evidence=evidence).json()
    url = f"/api/cases/{case['id']}/questions/{q['id']}"
    cells = [(f"e{e}:h{h}", ana if (e + h) % 2 else ben) for e in range(1, 5) for h in range(1, 5)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(lambda c: client.patch(url, headers=c[1]["h"], json={"cells": {c[0]: "I"}}).status_code,
                              cells))  # fmt: skip
    assert codes == [200] * len(cells)
    final = client.get(url, headers=ana["h"]).json()
    assert len(final["ratings"]) == 16 and final["version"] == 17
    assert final["analysis"]["ranking"][0]["inconsistency"] == final["analysis"]["ranking"][-1]["inconsistency"]
