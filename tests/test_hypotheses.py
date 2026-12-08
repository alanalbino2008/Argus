"""Competing identity hypotheses: the person's, a namesake's, or can't tell yet (1.164.0)."""

from __future__ import annotations

from datetime import date

import pytest

from argus.intel import hypotheses as H
from tests.test_disconfirm import KNOWN, cand, data
from tests.test_subjects import create

ACME = {**KNOWN, "employer": "Acme", "emails": ["jane@example.org"]}


def weigh(c, *others, known=ACME, person="Jane Doe"):
    return H.weigh(c, data(c, *others, known=known), person)


def standing(r):
    return {h["key"]: h["standing"] for h in r["hypotheses"]}


# ---------------------------------------------------------------- the three possibilities
def test_shared_details_fit_a_namesake_just_as_well():
    li = cand("c2", "https://linkedin.com/in/janedoe", status="open", display_name="Jane Doe", location="Leeds",
              company="Acme", headline="Chief nurse at Acme")  # fmt: skip
    r = weigh(li)
    assert r["leading"] == "unresolved" and r["weights"] == {"same": 0, "namesake": 0}
    assert r["why"].startswith("What it shares (the same name, the same place, names the known employer) would fit a "
                               "namesake just as well")  # fmt: skip
    same = next(h for h in r["hypotheses"] if h["key"] == "same")
    assert same["for"] == [] and same["fits"] == ["the same name (Jane Doe)", "the same place (Leeds)",
                                                  "names the known employer (Acme)"]  # fmt: skip
    # what would tell them apart: the most telling first, and who held which role at the employer
    missing = [m["what"] for m in r["missing"]]
    assert missing[:3] == ["Year of birth", "A contact detail", "Who held which role at Acme, and when"]
    role = r["missing"][2]
    assert role["action"] == {"kind": "coverage", "role": "Chief nurse", "organisation": "Acme"}
    assert "The finding gives the role “Chief nurse at Acme”." in role["why"]


def test_what_only_they_would_have_and_what_points_to_someone_else():
    gh = cand("c1", "https://github.com/jdoe", status="open", display_name="Jane Doe",
              bio="Write to me: jane@example.org", location="Leeds")  # fmt: skip
    r = weigh(gh)
    assert r["leading"] == "same" and r["weights"]["same"] == 3
    assert standing(r) == {"same": "leading", "namesake": "weakened", "unresolved": "weakened"}
    assert "Year of birth" in [m["what"] for m in r["missing"]] and "A contact detail" not in [
        m["what"] for m in r["missing"]
    ]
    tw = cand("c3", "https://x.com/jd", status="open", display_name="Jane Doe", location="Leeds", born="1991")
    r = weigh(tw)
    assert r["leading"] == "namesake" and standing(r)["same"] == "weakened"
    assert (
        "a different year of birth: born in 1991, not 1984"
        in next(h for h in r["hypotheses"] if h["key"] == "namesake")["for"]
    )
    both = cand("c4", "https://x.com/jd2", status="open", display_name="Jane Doe", bio="jane@example.org", born="1991")
    r = weigh(both)
    assert r["leading"] == "unresolved" and r["why"].startswith("Strong evidence points both ways")


def test_the_analysts_own_evidence():
    li = cand("c2", "https://linkedin.com/in/janedoe", status="open", display_name="Jane Doe", location="Leeds",
              company="Acme")  # fmt: skip
    li["hypotheses"] = {"other": "Jane Doe, the Acme nurse in Bristol", "evidence": [
        H.new_evidence("The Acme staff page of 2019 lists only one Jane Doe, the chief nurse", "same", "strong",
                       "https://web.archive.org/web/2019/acme.example/staff", by="ana", at="2026-12-08T10:00:00+00:00",
                       eid="hx_1")]}  # fmt: skip
    r = weigh(li)
    assert r["leading"] == "same" and r["evidence"][-1]["from"] == "ana, 08/12/2026"
    assert (
        next(h for h in r["hypotheses"] if h["key"] == "namesake")["label"]
        == "It is Jane Doe, the Acme nurse in Bristol's"
    )
    for bad, why in ((("x", "same", "strong", ""), "Say what"), (("The register", "maybe", "strong", ""), "which possibility"),
                     (("The register", "same", "huge", ""), "Strength"), (("The register", "same", "weak", "ftp://x"), "Source")):  # fmt: skip
        with pytest.raises(H.EvidenceError, match=why):
            H.new_evidence(*bad, by="ana", at="", eid="hx_2")
    title, body = H.as_note(r, date(2026, 12, 8))
    assert title == "Hypotheses: https://linkedin.com/in/janedoe as Jane Doe's: Same person"
    assert (
        "  = the same name (Jane Doe) (fits, but would fit the other too)" in body
        and "What would tell them apart:" in body
    )


# ---------------------------------------------------------------- from a case
def test_hypotheses_from_a_case(make_client):
    c = make_client(monitors_enabled="false")
    case_id = c.post(
        "/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True}
    ).json()["id"]
    sid = create(
        c, case_id, known={"names": ["Jane Doe"], "city": "Leeds", "employer": "Acme", "birth_year": 1984}
    ).json()["id"]
    finding = cand("c2", "https://linkedin.com/in/janedoe", status="open", display_name="Jane Doe", location="Leeds",
                   company="Acme")  # fmt: skip
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"c2": finding}))
    path = f"/api/cases/{case_id}/subjects/{sid}/candidates/c2/hypotheses"
    r = c.post(path, json={"other": "Jane Doe, the Bristol nurse", "save": True})
    assert r.status_code == 200, r.text
    assert r.json()["leading"] == "unresolved" and r.json()["other"] == "Jane Doe, the Bristol nurse"
    note = next(i for i in c.get(f"/api/cases/{case_id}").json()["items"] if i["id"] == r.json()["item_id"])
    assert note["title"].endswith(": Unresolved") and note["data"]["hypotheses"]["candidate"] == "c2"
    added = c.post(f"{path}/evidence", json={"text": "Companies House gives her birth year as 1991", "supports": "namesake",
                                             "strength": "strong", "source": "https://find-and-update.company-information.service.gov.uk/officers/x"})  # fmt: skip
    assert added.status_code == 201, added.text
    assert added.json()["leading"] == "namesake" and added.json()["added"].startswith("hx_")
    stored = next(x for x in c.get(f"/api/cases/{case_id}/subjects/{sid}").json()["candidates"] if x["id"] == "c2")
    assert (
        stored["hypotheses"]["other"] == "Jane Doe, the Bristol nurse"
        and stored["hypotheses"]["last"]["leading"] == "namesake"
    )
    assert len(stored["hypotheses"]["evidence"]) == 1
    assert c.post(f"{path}/evidence", json={"text": "hm", "supports": "same"}).status_code == 422
    assert c.post(f"{path}/evidence", json={"text": "Something", "supports": "maybe"}).status_code == 422
    gone = c.delete(f"{path}/evidence/{added.json()['added']}")
    assert gone.status_code == 200 and gone.json()["leading"] == "unresolved"
    assert c.delete(f"{path}/evidence/hx_nope").status_code == 404
    assert c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/nope/hypotheses", json={}).status_code == 404
    actions = [e["action"] for e in c.get("/api/audit?limit=20").json()]
    assert "subject.hypotheses" in actions and "subject.hypothesis_evidence" in actions
