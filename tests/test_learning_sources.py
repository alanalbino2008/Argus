"""Learning from confirmed sources: jobs and schools, Claude's quoted reading of an account, and what
Argus learned, with where from, and forgetting it."""

from __future__ import annotations

import pytest

from argus.intel import analyst
from argus.intel import subjects as S
from tests.test_learning import INSTA, LearningScans
from tests.test_subjects import run, wait

LINKEDIN = {"id": "c_li", "kind": "profile", "value": "https://www.linkedin.com/in/janedoe", "label": "LinkedIn: janedoe",
            "facts": {"display_name": "Jane Doe", "company": "St James's Hospital",
                      "bio": "Senior nurse at St James's Hospital. Formerly Leeds General Infirmary.",
                      "positions": ["Senior Nurse at St James's Hospital", "Staff Nurse at Leeds General Infirmary",
                                    "Volunteer at"],
                      "education": ["University of Leeds", "Roundhay School"]}}  # fmt: skip


def test_jobs_and_schools_on_a_confirmed_account_are_suggested():
    known = S.clean_known({"names": ["Jane Doe"], "employer": "St James's Hospital"})
    found = {(s["field"], s["value"]) for s in S.suggestions(LINKEDIN, known)}
    assert ("past_employers", "Leeds General Infirmary") in found
    assert ("schools", "University of Leeds") in found and ("schools", "Roundhay School") in found
    assert not any(v == "St James's Hospital" for f, v in found if f == "past_employers")  # their current job
    assert all(s["via"] == "rules" for s in S.suggestions(LINKEDIN, known))
    learned = S.accept_suggestions(known, [s for s in S.suggestions(LINKEDIN, known) if s["field"] == "schools"])
    assert learned["schools"] == ["University of Leeds", "Roundhay School"]
    # Already known: not suggested again.
    assert not any(s["field"] == "schools" for s in S.suggestions(LINKEDIN, learned))


def test_schools_and_past_employers_are_cleaned_and_never_searched():
    known = S.clean_known({"schools": ["  University of  Leeds ", "university of leeds", ""], "past_employers": "Acme"})
    assert known["schools"] == ["University of Leeds"] and known["past_employers"] == ["Acme"]
    assert S.searches(known, set()) == []
    with pytest.raises(S.KnownDetailsError):
        S.clean_known({"schools": [f"School {i}" for i in range(S.MAX_EACH + 1)]})


def test_a_known_school_or_past_employer_scores_a_candidate():
    known = S.clean_known({"names": ["Jane Doe"], "schools": ["University of Leeds"], "past_employers": ["Acme Ltd"]})
    other = {"id": "c_2", "kind": "profile", "value": "https://www.linkedin.com/in/jdoe2", "grade": "possible",
             "facts": {"display_name": "J Doe", "education": ["University of Leeds"],
                       "positions": ["Engineer at Acme Ltd"]}}  # fmt: skip
    result = S.score(other, known)
    assert "names a known school (University of Leeds)" in result["agree"]
    assert "names a known past employer (Acme Ltd)" in result["agree"]
    assert not any("school" in a for a in S.score({**other, "facts": {"education": ["Leeds Beckett"]}}, known)["agree"])


SOURCE = S.learn_material({**LINKEDIN, "facts": {**LINKEDIN["facts"], "bio": "Nurse in Harrogate. Say hi: jane@doe.dev, "
                                                  "or @janedoe_rn on Threads"}})  # fmt: skip


def test_claude_reading_is_kept_only_when_quoted_exactly():
    known = S.clean_known({"names": ["Jane Doe"]})
    output = {"facts": [
        {"field": "city", "value": "Harrogate", "quote": "Nurse in Harrogate"},
        {"field": "email", "value": "jane@doe.dev", "quote": "Say hi: jane@doe.dev"},
        {"field": "username", "value": "@janedoe_rn", "quote": "@janedoe_rn on Threads"},
        {"field": "school", "value": "Roundhay School", "quote": "EDUCATION: Roundhay School"},
        {"field": "employer", "value": "NHS Trust", "quote": "Nurse in Harrogate"},  # not in its quote
        {"field": "phone", "value": "+44 7700 900999", "quote": "call +44 7700 900999"},  # not in the account
        {"field": "name", "value": "Jane Doe", "quote": "NAME SHOWN: Jane Doe"},  # already known
        {"field": "religion", "value": "x", "quote": "x"},  # not a field
    ]}  # fmt: skip
    found, dropped = S.ai_suggestions(LINKEDIN, known, output, SOURCE)
    assert {(s["field"], s["value"]) for s in found} == {
        ("city", "Harrogate"),
        ("emails", "jane@doe.dev"),
        ("usernames", "janedoe_rn"),
        ("schools", "Roundhay School"),
    }
    assert dropped == 3
    assert all(s["via"] == "claude" and s["why"].startswith("the account says “") for s in found)
    # A field already filled is not offered again; a bad value is not offered at all.
    again, _ = S.ai_suggestions(LINKEDIN, {**known, "city": "Leeds"}, {"facts": [
        {"field": "city", "value": "Harrogate", "quote": "Nurse in Harrogate"},
        {"field": "email", "value": "jane@", "quote": "Say hi: jane@"}]}, SOURCE)  # fmt: skip
    assert again == []


def test_the_learn_task_is_an_analyst_task():
    assert "learn" in analyst.TASKS and analyst.BASE_CREDITS["learn"] == 5 and analyst.SCHEMAS["learn"]
    assert "never guesses" in analyst.TASK_PROMPTS["learn"] and "anyone else" in analyst.TASK_PROMPTS["learn"]


def test_what_was_learned_and_forgetting_it():
    before = S.clean_known({"names": ["Jane Doe"]})
    cand = {"id": "c_x", "kind": "profile", "value": INSTA, "label": "Instagram: janedoe84", "avatar_hash": "0f" * 8,
            "facts": {"avatar_url": "https://cdn.example/p.jpg", "timezone": {"usual_offset": "+01:00"}}}  # fmt: skip
    after = S.add_to_known(before, cand)
    entries = S.confirm_learned(before, after, cand)
    assert {e["field"] for e in entries} == {"photo_urls", "utc_offset"}
    data = {"known": after, "learned": []}
    S.record_learned(data, entries, by="ana", at="2026-12-01T00:00:00Z")
    assert {e["label"] for e in data["learned"]} == {"Profile picture", "Usual time zone"}
    photo = next(e for e in data["learned"] if e["field"] == "photo_urls")
    forgot = S.forget(after, [photo])
    assert forgot["photo_urls"] == [] and forgot["photo_hash"] is None and forgot["utc_offset"] == "+01:00"
    data["known"] = forgot
    S.prune_learned(data)
    assert [e["field"] for e in data["learned"]] == ["utc_offset"]


def test_read_with_claude_then_accept_and_forget(make_client, monkeypatch):
    from argus.accounts import connect_client

    c = make_client(monitors_enabled="false")
    c.app.state.playbook_scan = LearningScans()
    case_id = c.post("/api/cases", json={"title": "F", "purpose": "Fraud report R-40", "confirmed": True}).json()["id"]
    sid = c.post(f"/api/cases/{case_id}/subjects", json={"name": "Jane Doe", "confirmed": True,
                 "known": {"names": ["Jane Doe"], "usernames": ["janedoe84"]}}).json()["id"]  # fmt: skip
    run(c, case_id, sid, rounds=1)
    insta = next(x for x in wait(c, case_id, sid)["candidates"] if x["value"] == INSTA)
    base = f"/api/cases/{case_id}/subjects/{sid}"
    read = f"{base}/candidates/{insta['id']}/read"
    assert c.post(read, json={"ai_acknowledged": True}).status_code in (409, 503)  # not confirmed yet
    confirmed = c.post(f"{base}/candidates/{insta['id']}/confirm", json={"search": False}).json()
    wait(c, case_id, sid)
    assert c.post(read, json={"ai_acknowledged": False}).status_code == 428
    monkeypatch.setattr(connect_client, "ai_access", lambda: None)
    assert c.post(read, json={"ai_acknowledged": True}).status_code == 503

    sent = {}

    async def fake_ai(task, material):
        sent.update(task=task, material=material)
        return {"output": {"facts": [
                    {"field": "name", "value": "Jane Doe-Smith", "quote": "NAME SHOWN: Jane Doe-Smith"},
                    {"field": "username", "value": "janed_x", "quote": "also tiktok.com/@janed_x"},
                    {"field": "email", "value": "secret@other.example", "quote": "secret@other.example"}]},
                "model": "test-model", "via": "own_key", "credits": None}  # fmt: skip

    monkeypatch.setattr(connect_client, "ai_access", lambda: "own_key")
    monkeypatch.setattr(connect_client, "ai", fake_ai)
    r = c.post(read, json={"ai_acknowledged": True})
    assert r.status_code == 200, r.text
    assert sent["task"] == "learn" and "BIO: Nurse. Bookings: hello@janedoe.dev" in sent["material"]
    assert r.json()["read"] == {"found": 1, "dropped": 1, "credits": None, "model": "test-model"}
    by_claude = [x for x in r.json()["suggestions"] if x["via"] == "claude"]
    assert [(x["field"], x["value"]) for x in by_claude] == [("usernames", "janed_x")]
    # The name was already suggested by Argus's own rules: listed once.
    assert len([x for x in r.json()["suggestions"] if x["field"] == "names"]) == 1
    assert next(x for x in r.json()["candidates"] if x["id"] == insta["id"])["read"]["found"] == 1

    pick = [x["id"] for x in r.json()["suggestions"] if x["field"] in ("city", "employer")]
    accepted = c.post(f"{base}/suggestions/accept", json={"ids": pick, "search": False}).json()
    learned = {e["field"]: e for e in accepted["learned"]}
    assert learned["city"]["value"] == "Leeds" and learned["city"]["via"] == "rules"
    assert learned["city"]["from"] == insta["label"] and learned["city"]["by"]
    assert confirmed["learned"] == [] or all(e["via"] == "confirm" for e in confirmed["learned"])

    forgot = c.post(f"{base}/learned/forget", json={"ids": [learned["city"]["id"]]})
    assert forgot.status_code == 200, forgot.text
    assert forgot.json()["known"]["city"] == "" and not any(e["field"] == "city" for e in forgot.json()["learned"])
    assert c.post(f"{base}/learned/forget", json={"ids": [learned["city"]["id"]]}).status_code == 404
    # Confirming again never brings the forgotten town back.
    again = c.post(f"{base}/candidates/{insta['id']}/confirm", json={"search": False}).json()
    assert not any(x["field"] == "city" for x in again["suggestions"])
    actions = {e["action"] for e in c.get("/api/audit?limit=100").json()}
    assert {"subject.read_account", "subject.learn", "subject.forget"} <= actions

    # Editing the known details by hand drops what was learned and then removed.
    known = {**forgot.json()["known"], "employer": ""}
    known = {k: v for k, v in known.items() if k not in ("photo_urls", "photo_hash")}
    edited = c.put(f"{base}", json={"known": known}).json()
    assert not any(e["field"] == "employer" for e in edited["learned"])
