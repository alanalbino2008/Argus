"""1.178.0: what has been searched for a person, what it found, what is missing, and questions to jog memory."""

from __future__ import annotations

from tests.test_subjects import create, run, sj, wait  # noqa: F401  (fixture)


def test_coverage_before_and_after_a_search_then_answers(sj):  # noqa: F811
    c, _scans, case_id = sj
    sid = create(c, case_id).json()["id"]
    path = f"/api/cases/{case_id}/subjects/{sid}"
    before = c.get(f"{path}/coverage").json()
    assert before["details"] and all(d["state"] == "never" and d["found"] == 0 for d in before["details"])
    assert {"Phone number", "Profile picture"} <= {m["label"] for m in before["missing"]}
    assert "Email address" not in {m["label"] for m in before["missing"]}
    assert before["summary"]["to_search"] == len(before["details"])
    # A year of birth is known (KNOWN), so it isn't asked for; the rest are.
    ids = {p["id"] for p in before["prompts"]}
    assert "birth_year" not in ids and {"first_email", "gaming", "other_names", "old_phones"} <= ids
    city = next(b for b in before["background"] if b["field"] == "city")
    assert city["known"] and city["values"] == ["Leeds"]

    assert run(c, case_id, sid, rounds=1).status_code == 202
    wait(c, case_id, sid)
    after = c.get(f"{path}/coverage").json()
    by = {(d["kind"], d["value"]): d for d in after["details"]}
    assert by[("username", "jdoe")]["state"] == "current" and by[("username", "jdoe")]["found"] >= 1
    assert by[("email", "jane@example.org")]["found"] >= 1
    assert after["summary"]["with_results"] >= 2 and after["summary"]["to_search"] == 0

    answers = [{"field": "emails", "value": "jdoe1984@hotmail.com"}, {"field": "usernames", "value": "darkstar84"},
               {"field": "past_employers", "value": "Old Co"}, {"field": "emails", "value": "jane@example.org"},
               {"field": "notafield", "value": "x"}]  # fmt: skip
    r = c.post(f"{path}/coverage/answers", json={"answers": answers})
    assert r.status_code == 200, r.text
    body = r.json()
    assert {(a["field"], a["value"]) for a in body["added"]} == {
        ("emails", "jdoe1984@hotmail.com"), ("usernames", "darkstar84"), ("past_employers", "Old Co")}  # fmt: skip
    known = body["subject"]["known"]
    assert "darkstar84" in known["usernames"] and "Old Co" in known["past_employers"]
    # The new details are now to search; the town and employer changing nothing else.
    again = c.get(f"{path}/coverage").json()
    assert {(d["kind"], d["state"]) for d in again["details"] if d["value"] in ("darkstar84", "jdoe1984@hotmail.com")} == {
        ("username", "never"), ("email", "never")}  # fmt: skip
    assert c.post(f"{path}/coverage/answers", json={"answers": answers[:1]}).status_code == 409
    bad = c.post(f"{path}/coverage/answers", json={"answers": [{"field": "emails", "value": "not-an-email"}]})
    assert bad.status_code == 422


def test_year_of_birth_is_asked_only_while_unknown(sj):  # noqa: F811
    c, _scans, case_id = sj
    sid = create(c, case_id, known={"names": ["Jane Doe"]}).json()["id"]
    path = f"/api/cases/{case_id}/subjects/{sid}"
    assert "birth_year" in {p["id"] for p in c.get(f"{path}/coverage").json()["prompts"]}
    young = c.post(f"{path}/coverage/answers", json={"answers": [{"field": "birth_year", "value": "2020"}]})
    assert young.status_code == 422  # never children
    ok = c.post(f"{path}/coverage/answers", json={"answers": [{"field": "birth_year", "value": "1984"}]})
    assert ok.status_code == 200 and ok.json()["subject"]["known"]["birth_year"] == 1984
    assert "birth_year" not in {p["id"] for p in c.get(f"{path}/coverage").json()["prompts"]}
