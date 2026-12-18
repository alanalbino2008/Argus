"""A second analyst's review before a consequential finding is relied on (1.166.0)."""

from __future__ import annotations

import pytest

from argus.intel import review as R
from tests.test_disconfirm import KNOWN, cand, data
from tests.test_subjects import create

ACME = {**KNOWN, "employer": "Acme", "emails": ["jane@example.org"]}


def linkedin(**extra):
    c = cand("c2", "https://linkedin.com/in/janedoe", status="confirmed", display_name="Jane Doe", location="Leeds",
             company="Acme", headline="Chief nurse at Acme")  # fmt: skip
    return {**c, "decided_by": "alice", "decided_ref": R.ref("alice-key"), "note": "Same employer and town", **extra}


def test_what_makes_a_finding_consequential():
    shown = cand("c1", "https://github.com/jdoe", display_name="Jane Doe", bio="jane@example.org")
    assert R.consequential(shown, data(shown, known=ACME), "Jane Doe") == []  # a known email: shown to be theirs
    li = linkedin(conflict=["a different year of birth"], challenge={"namesakes": 4})
    li["introduced_field"] = "profiles"
    keys = [r["key"] for r in R.consequential(li, data(li, known=ACME), "Jane Doe")]
    assert keys == ["searched_from", "conflict", "namesakes", "not_shown"]
    email = cand("c3", "jd@example.net", kind="email")
    assert R.consequential(email, data(email, known=ACME), "Jane Doe")[0]["key"] == "contact"
    assert R.start(shown, data(shown, known=ACME), "Jane Doe", by="Argus", at="t") is None
    assert R.start(shown, data(shown, known=ACME), "Jane Doe", by="Argus", at="t", review_all=True)["reasons"][0][
        "key"] == "policy"  # fmt: skip


def test_four_eyes_blind_first_and_a_third_analyst_settles_a_dispute():
    li = linkedin()
    d = data(li, known=ACME)
    li["review"] = R.start(li, d, "Jane Doe", by="Argus", at="t0")
    alice, bob, carol = R.ref("alice-key"), R.ref("bob-key"), R.ref("carol-key")
    with pytest.raises(R.ReviewError, match="a second analyst has to review it") as err:
        R.record(li, "theirs", "It fits what we know.", who=alice, name="alice", at="t1")
    assert err.value.status == 403
    seen = R.packet(li, d, "Jane Doe", who=bob, name="bob")
    assert seen["blind"] and seen["can_review"] and "first" not in seen and "reviews" not in seen
    assert "Same employer" not in str(seen)  # the first analyst's reasons are not shown before the verdict
    with pytest.raises(R.ReviewError, match="Say why"):
        R.record(li, "not_theirs", "no", who=bob, name="bob", at="t1")
    assert R.record(li, "cannot_tell", "Only the name, town and employer: a namesake fits.", who=bob, name="bob",
                    at="t1")["state"] == "disputed"  # fmt: skip
    assert not R.relied_on(li)
    with pytest.raises(R.ReviewError, match="already reviewed"):
        R.record(li, "theirs", "On reflection it fits.", who=bob, name="bob", at="t2")
    after = R.packet(li, d, "Jane Doe", who=bob, name="bob")
    assert not after["blind"] and after["first"]["note"] == "Same employer and town"
    assert R.record(li, "theirs", "The 2019 staff page names one Jane Doe.", who=carol, name="carol",
                    at="t3")["state"] == "upheld"  # fmt: skip
    assert R.relied_on(li) and [r["round"] for r in li["review"]["reviews"]] == ["second", "third"]
    with pytest.raises(R.ReviewError, match="settled"):
        R.record(li, "theirs", "Agree with the others.", who=R.ref("dan-key"), name="dan", at="t4")


def test_a_review_notes_when_the_evidence_changed_after_it():
    li = linkedin()
    li["review"] = R.start(li, data(li, known=ACME), "Jane Doe", by="Argus", at="t0")
    R.record(li, "theirs", "The staff page settles it.", who=R.ref("bob-key"), name="bob", at="t1")
    assert R.summary(li)["state"] == "agreed" and not R.changed(li)
    li["hypotheses"] = {"evidence": [{"id": "hx_1"}]}
    assert R.summary(li)["changed"]
    again = R.ask(li, "new evidence", by="carol", at="t2")
    assert again["state"] == "pending" and again["history"][0]["state"] == "agreed"


def team(c):
    def key(name, role):
        r = c.post("/api/keys", json={"name": name, "role": role})
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['key']}"}

    return {"alice": key("alice", "analyst"), "bob": key("bob", "analyst"), "carol": key("carol", "analyst"),
            "vic": key("vic", "viewer")}  # fmt: skip


def test_second_review_through_the_api(make_client):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"], "city": "Leeds", "employer": "Acme"}).json()["id"]
    open_ = {**linkedin(), "status": "open", "score": 60}
    for k in ("decided_by", "decided_ref", "note"):
        open_.pop(k)
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"c2": open_}))
    base = f"/api/cases/{case_id}/subjects/{sid}/candidates/c2"
    confirmed = c.post(f"{base}/confirm", json={"capture": False, "note": "Same employer and town"},
                       headers=p["alice"])  # fmt: skip
    assert confirmed.status_code == 200, confirmed.text
    found = next(x for x in confirmed.json()["candidates"] if x["id"] == "c2")
    assert found["review"]["state"] == "pending" and "decided_ref" in found
    queue = c.get(f"/api/cases/{case_id}/reviews", headers=p["bob"]).json()
    assert queue["awaiting"] == 1 and queue["yours"] == 1 and queue["reviews"][0]["marked_by"] == "alice"
    assert queue["reviews"][0]["label"] == "https://linkedin.com/in/janedoe"
    assert queue["reviews"][0]["state_label"] == "Awaiting a second analyst"
    assert c.get(f"/api/cases/{case_id}/reviews", headers=p["alice"]).json()["yours"] == 0
    own = c.post(f"{base}/review", json={"verdict": "theirs", "reasons": "I am sure it is hers."}, headers=p["alice"])
    assert own.status_code == 403
    blind = c.get(f"{base}/review", headers=p["bob"]).json()
    assert blind["blind"] and "first" not in blind
    viewer = c.get(f"{base}/review", headers=p["vic"]).json()
    assert not viewer["can_review"] and viewer["why_not"] == "Reviewing needs analyst access."
    assert (
        c.post(f"{base}/review", json={"verdict": "theirs", "reasons": "x" * 20}, headers=p["vic"]).status_code == 403
    )
    r = c.post(f"{base}/review", json={"verdict": "not_theirs", "reasons": "Another Jane Doe is the Acme chief nurse."},
               headers=p["bob"])  # fmt: skip
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "disputed" and r.json()["first"]["note"] == "Same employer and town"
    items = c.get(f"/api/cases/{case_id}").json()["items"]
    note = next(i for i in items if i["id"] == r.json()["item_id"])
    assert note["title"].startswith("Second review:") and "It is not theirs" in note["body"]
    report = c.get(f"/api/cases/{case_id}/report.html").text
    assert "Disputed or overturned on review (1)" in report and "Disputed: awaiting a third analyst" in report
    third = c.post(f"{base}/review", json={"verdict": "theirs", "reasons": "The register entry gives her role."},
                   headers=p["carol"]).json()  # fmt: skip
    assert third["state"] == "upheld" and [v["round"] for v in third["reviews"]] == ["second", "third"]
    entity = next(i for i in c.get(f"/api/cases/{case_id}").json()["items"] if i["id"] == found["decision_id"])
    assert entity["data"]["attributes"]["review"] == "upheld"
    assert "Upheld by a third analyst" in c.get(f"/api/cases/{case_id}/report.html").text
    assert c.post(f"{base}/review/ask", json={}, headers=p["bob"]).json()["state"] == "pending"
    assert c.post(f"{base}/review/ask", json={}, headers=p["bob"]).status_code == 409
