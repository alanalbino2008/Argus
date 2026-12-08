"""The next check, ranked by what it could resolve (1.165.0)."""

from __future__ import annotations

from argus.intel import hypotheses as H
from argus.intel import next_checks as N
from tests.test_disconfirm import KNOWN, cand, data
from tests.test_subjects import create

ACME = {**KNOWN, "employer": "Acme", "emails": ["jane@example.org"]}


def ranked(c, *others, known=ACME):
    d = data(c, *others, known=known)
    return N.rank(c, d, H.weigh(c, d, "Jane Doe"))


def by_key(checks):
    return {c["key"]: c for c in checks}


def linkedin(**facts):
    return cand("c2", "https://linkedin.com/in/janedoe", status="open", display_name="Jane Doe", location="Leeds",
                company="Acme", headline="Chief nurse at Acme", **facts)  # fmt: skip


def test_checks_are_ranked_by_what_they_could_resolve_then_cost():
    checks = ranked(linkedin())
    assert [(c["key"], c["value"]["level"], c["cost"]["level"]) for c in checks] == [
        ("photo", "decisive", "free"), ("role", "decisive", "document"), ("contact", "one_way", "page"),
        ("links", "one_way", "page"), ("birth_year", "one_way", "document"),
        ("another_mention", "little", "search"), ("namesakes", "little", "search")]  # fmt: skip
    role = by_key(checks)["role"]
    assert role["action"] == {"kind": "coverage", "role": "Chief nurse", "organisation": "Acme"}
    assert [(o["leads_to"], o["effect"]) for o in role["outcomes"]] == [
        ("same", "settles it: theirs"),
        ("namesake", "settles it: a namesake's"),
        ("unresolved", "changes nothing"),
    ]
    assert role["value"]["explain"].startswith("Either answer decides it: if it names one Jane Doe there")


def test_a_matching_year_of_birth_proves_less_than_a_different_one_disproves():
    born = by_key(ranked(linkedin()))["birth_year"]
    assert [o["leads_to"] for o in born["outcomes"]] == ["unresolved", "namesake", "unresolved"]
    assert born["value"]["explain"] == ("Only one answer moves it: if it gives another year, settles it: a "
                                        "namesake's. If it gives 1984, or a year either side or it gives no year, it "
                                        "stays unresolved.")  # fmt: skip


def test_another_copy_of_the_same_story_adds_little():
    more = by_key(ranked(linkedin()))["another_mention"]
    assert more["value"]["label"] == "Adds little" and all(o["effect"] == "changes nothing" for o in more["outcomes"])
    assert "copies of one announcement are not independent" in more["value"]["explain"]


def test_once_it_leads_a_check_can_confirm_or_overturn_it():
    li = linkedin(bio="jane@example.org")  # a known email: theirs leads
    checks = by_key(ranked(li))
    assert "contact" not in checks  # already shown
    born = checks["birth_year"]
    assert [o["effect"] for o in born["outcomes"]] == ["confirms it: theirs", "unsettles it: from theirs to unresolved",
                                                       "changes nothing"]  # fmt: skip
    assert born["value"]["level"] == "decisive"


def test_the_findings_still_in_question():
    settled = cand("c1", "https://github.com/jdoe", display_name="Jane Doe", bio="jane@example.org")  # theirs, shown
    doubtful = cand(
        "c3", "https://x.com/jd", display_name="Jane Doe", location="Leeds", company="Acme"
    )  # theirs, not shown
    no = cand("c4", "https://x.com/no", status="rejected", display_name="Jane Doe")
    out = N.questions(data(settled, linkedin(), doubtful, no, known=ACME), "Jane Doe")
    assert [q["candidate"] for q in out["questions"]] == ["c3", "c2"]  # marked theirs but not shown to be: first
    assert out["questions"][0]["question"] == "Is https://x.com/jd Jane Doe's?"
    assert all(b["value"]["level"] != "little" for b in out["best"]) and out["best"][0]["candidate"] == "c3"


def test_next_checks_from_a_case(make_client):
    c = make_client(monitors_enabled="false")
    case_id = c.post(
        "/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True}
    ).json()["id"]
    sid = create(
        c, case_id, known={"names": ["Jane Doe"], "city": "Leeds", "employer": "Acme", "birth_year": 1984}
    ).json()["id"]
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"c2": linkedin()}))
    r = c.get(f"/api/cases/{case_id}/subjects/{sid}/next-checks")
    assert r.status_code == 200, r.text
    assert r.json()["open"] == 1 and r.json()["questions"][0]["checks"][0]["key"] == "photo"
    weighed = c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/c2/hypotheses", json={"save": True}).json()
    assert weighed["checks"][1]["key"] == "role"
    note = next(i for i in c.get(f"/api/cases/{case_id}").json()["items"] if i["id"] == weighed["item_id"])
    assert "Next checks, by what they could resolve:" in note["body"] and "(Settles it either way; " in note["body"]
    # recording what a check showed: its outcome, as evidence
    role = weighed["checks"][1]
    outcome = role["outcomes"][1]
    added = c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/c2/hypotheses/evidence",
                   json={"text": f"{role['title']}: {outcome['if']}", "supports": outcome["supports"],
                         "strength": outcome["strength"]})  # fmt: skip
    assert added.json()["leading"] == "namesake"
    assert c.get(f"/api/cases/{case_id}/subjects/{sid}/next-checks").json()["questions"][0]["leading"] == "namesake"
    assert c.get(f"/api/cases/{case_id}/subjects/nope/next-checks").status_code == 404
