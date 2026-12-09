"""Leads from a profile: the work it names, looked up where it was published. (1.170.0)"""

from __future__ import annotations

import asyncio
import json

from argus.intel import leads as L
from tests.test_disconfirm import cand
from tests.test_review import team
from tests.test_subjects import create

DOI = "10.1000/harbour.2021.7"
ORCID_ID = "0000-0002-1825-0097"  # ORCID's own example iD: its check digit is right
CROSSREF = {"message": {"title": ["Harbour Lights: light in public space"], "publisher": "Example Press",
                        "container-title": ["Journal of Light"], "issued": {"date-parts": [[2021, 5]]},
                        "author": [{"given": "Sam", "family": "Lee", "sequence": "first"},
                                   {"given": "Jane", "family": "Doe", "sequence": "additional"}]}}  # fmt: skip
ORCID_RECORD = {
    "person": {"name": {"given-names": {"value": "Jane"}, "family-name": {"value": "Doe"}}},
    "activities-summary": {
        "employments": {"affiliation-group": [{"summaries": [{"employment-summary": {
            "organization": {"name": "Northline"}, "role-title": "Designer"}}]}]},
        "works": {"group": [{"external-ids": {"external-id": [{"external-id-type": "doi",
                                                               "external-id-value": DOI.upper()}]},
                             "work-summary": [{"title": {"title": {"value": "Harbour Lights"}}}]}]},
    },
}  # fmt: skip
BIO = "Designer at Northline. Lighting for festivals and public spaces across the north of England since 2015."
PORTFOLIO = f"""<html><head><title>Jane Doe, lighting designer</title></head><body>
<h1>Jane Doe</h1><p>I'm Jane Doe. {BIO}</p>
<p>Recent work: <a href="https://harbourfest.example/2023/credits">Harbour Lights festival</a>,
<a href="https://www.instagram.com/janedoe">Instagram</a></p></body></html>"""
CREDITS = """<html><head><title>Harbour Lights 2023: credits</title></head><body><h2>Lighting</h2>
<p>Lighting design by Northline. Lead designer Sam Lee; lighting assistant Jane Doe.</p></body></html>"""
COPY = f"<html><body><h2>Speakers</h2><p>Jane Doe. {BIO}</p></body></html>"
PAGES = {
    f"https://api.crossref.org/works/{DOI}": (200, json.dumps(CROSSREF)),
    f"https://pub.orcid.org/v3.0/{ORCID_ID}/record": (200, json.dumps(ORCID_RECORD)),
    "https://janedoe.dev": (200, PORTFOLIO),
    "https://harbourfest.example/2023/credits": (200, CREDITS),
    "https://talks.example/speakers": (200, COPY),
    "https://members.example/jane": (200, "<html><body><p>Please sign in to continue.</p></body></html>"),
}


def profile(**facts):
    base = {"display_name": "Jane Doe", "headline": "Designer at Northline", "website": "https://janedoe.dev",
            "bio": f"Lighting designer. Paper: https://doi.org/{DOI}. ORCID {ORCID_ID}. Not an iD: 0000-0002-1825-0098"}  # fmt: skip
    return {**cand("p1", "https://www.linkedin.com/in/janedoe", **{**base, **facts}), "platform": "LinkedIn"}


def data_for(c):
    return {"known": {"names": ["Jane Doe"], "websites": []}, "candidates": {c["id"]: c}}


calls: list[str] = []


async def fetch(url, headers):
    calls.append(url)
    return PAGES.get(url, (404, ""))


def run(clue, c=None, excerpt=""):
    c = c or profile()
    return asyncio.run(L.follow(fetch, clue, names=["Jane Doe"], data=data_for(c), profile=L.profile_text(c, excerpt),
                                at="2026-12-09T10:00:00"))  # fmt: skip


def clue_of(kind, value, field="bio", **extra):
    return {"id": L.clue_id(kind, value), "kind": kind, "value": value, "field": field, "quote": value, **extra}


def test_clues_are_taken_word_for_word_from_the_profile():
    found = L.clues(profile(links=["https://www.instagram.com/janedoe", "https://janedoe.dev"]))
    kinds = {(c["kind"], c["value"]) for c in found}
    assert kinds == {("doi", DOI), ("orcid", ORCID_ID), ("site", "https://janedoe.dev")}  # one site, no Instagram
    doi = next(c for c in found if c["kind"] == "doi")
    assert doi["field"] == "bio" and DOI in doi["quote"]
    assert not L.orcid_ok("0000-0002-1825-0098") and L.orcid_ok(ORCID_ID)
    pasted = L.clues(
        cand("p2", "https://www.instagram.com/janedoe"), excerpt="Credits: https://harbourfest.example/2023/credits."
    )
    assert [(c["kind"], c["field"], c["value"]) for c in pasted] == [
        ("site", "excerpt", "https://harbourfest.example/2023/credits")
    ]


def test_a_publication_is_checked_against_the_publishers_record():
    r = run(clue_of("doi", DOI))
    assert r["outcome"] == "credited" and r["independent"] and r["reliability"] == "B"
    assert r["record"]["url"] == f"https://doi.org/{DOI}" and r["record"]["publisher"] == "Example Press"
    assert "Jane Doe" in r["passage"]["quote"] and len(r["passage"]["sha256"]) == 64 and r["requests"] == 1
    assert "author of “Harbour Lights: light in public space” (Journal of Light, 2021)" in r["detail"]
    other = asyncio.run(L.follow(fetch, clue_of("doi", DOI), names=["Joan Roe"], data=data_for(profile()), profile="",
                                 at="t"))  # fmt: skip
    assert other["outcome"] == "not_credited" and not other["supported"] and "another name" in other["detail"]
    assert run(clue_of("doi", "10.1000/missing"))["outcome"] == "not_found"
    initials = json.loads(json.dumps(CROSSREF))
    initials["message"]["author"][1] = {"given": "J. M.", "family": "Doe"}
    PAGES["https://api.crossref.org/works/10.1000/initials"] = (200, json.dumps(initials))
    r = run(clue_of("doi", "10.1000/initials"))
    assert r["outcome"] == "credited" and "initials only" in r["detail"] and L.strength(r) == "moderate"
    PAGES["https://api.crossref.org/works/10.1000/other"] = (200, json.dumps({"message": {**initials["message"],
        "author": [{"given": "K.", "family": "Doe"}]}}))  # fmt: skip
    assert run(clue_of("doi", "10.1000/other"))["outcome"] == "not_credited"


def test_an_orcid_record_is_self_reported_and_its_works_are_new_clues():
    r = run(clue_of("orcid", ORCID_ID))
    assert r["outcome"] == "named" and not r["independent"] and r["reliability"] == "C"
    assert "Designer at Northline" in r["passage"]["quote"]
    assert [(n["kind"], n["value"], n["parent"]) for n in r["next"]] == [("doi", DOI, L.clue_id("orcid", ORCID_ID))]


def test_their_own_site_leads_to_the_organisations_that_can_bear_it_out():
    own = run(clue_of("site", "https://janedoe.dev", field="website"))
    assert own["outcome"] == "named" and not own["independent"] and "self-reported" in own["independence"]
    assert [n["value"] for n in own["next"]] == ["https://harbourfest.example/2023/credits"]  # not Instagram
    credits = run(own["next"][0])
    assert credits["outcome"] == "named" and credits["independent"]
    assert "lighting assistant Jane Doe" in credits["passage"]["quote"]
    # a page that repeats the profile's own wording repeats the claim: not independent
    talk = run(clue_of("site", "https://talks.example/speakers", field="portfolio", parent="x"), profile(about=BIO))
    assert talk["outcome"] == "named" and not talk["independent"] and "repeats their profile" in talk["independence"]
    walled = run(clue_of("site", "https://members.example/jane", field="excerpt"))
    assert walled["outcome"] == "unreadable" and "sign in" in walled["detail"]


def test_leads_through_the_api(make_client, monkeypatch):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"], "city": "Leeds"}).json()["id"]
    found = {**profile(), "status": "open", "score": 60}
    walled = {**cand("p2", "https://www.instagram.com/janedoe"), "status": "open", "platform": "Instagram"}
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"p1": found, "p2": walled}))
    for cid in ("p1", "p2"):
        c.post(
            f"/api/cases/{case_id}/subjects/{sid}/candidates/{cid}/confirm", json={"capture": False}, headers=p["alice"]
        )
    base = f"/api/cases/{case_id}/subjects/{sid}/leads"
    view = c.get(base, headers=p["vic"]).json()
    by = {x["candidate"]: x for x in view["profiles"]}
    assert {x["kind"] for x in by["p1"]["clues"]} == {"doi", "orcid", "site"}
    assert "sign in" in by["p2"]["limitation"] and by["p2"]["question"]
    real = L.follow
    monkeypatch.setattr(L, "follow", lambda _fetch, clue, **kw: real(fetch, clue, **kw))
    orcid = L.clue_id("orcid", ORCID_ID)
    assert c.post(f"{base}/follow", json={"candidate": "p1", "clue": orcid}, headers=p["vic"]).status_code == 403
    r = c.post(f"{base}/follow", json={"candidate": "p1", "clue": orcid}, headers=p["bob"])
    assert r.status_code == 200, r.text
    assert r.json()["result"]["outcome"] == "named" and r.json()["requests"] == 1
    # the ORCID record's work is a new clue; following it checks Crossref
    doi = L.clue_id("doi", DOI)
    assert doi in [x["id"] for x in next(x for x in r.json()["profiles"] if x["candidate"] == "p1")["clues"]]
    r = c.post(f"{base}/follow", json={"candidate": "p1", "clue": doi}, headers=p["bob"]).json()
    assert r["supported"] == 2 and r["independent"] == 1
    assert (
        c.post(f"{base}/{orcid}/keep", json={"candidate": "p1"}, headers=p["bob"]).status_code == 201
    )  # self-reported
    kept = c.post(f"{base}/{doi}/keep", json={"candidate": "p1"}, headers=p["bob"])
    assert kept.status_code == 201, kept.text
    assert c.post(f"{base}/{doi}/keep", json={"candidate": "p1"}, headers=p["bob"]).status_code == 409
    items = c.get(f"/api/cases/{case_id}", headers=p["alice"]).json()["items"]
    note = next(i for i in items if i["id"] == kept.json()["item_id"])
    assert "1. Supplied profile" in note["body"] and "Independent: yes" in note["body"] and "SHA-256" in note["body"]
    g = c.get(f"/api/cases/{case_id}/subjects/{sid}/candidates/p1/grading", headers=p["alice"]).json()
    weighed = c.post(
        f"/api/cases/{case_id}/subjects/{sid}/candidates/p1/hypotheses", json={}, headers=p["alice"]
    ).json()
    mine = [e for e in weighed["evidence"] if e["kind"] == "analyst"]
    assert [(e["strength"], e["independent"]) for e in mine] == [("weak", False), ("strong", True)]
    assert g["suggested"]["why_credibility"]
    # an excerpt the analyst pasted gives the walled profile its clues
    r = c.post(f"{base}/excerpt", json={"candidate": "p2", "text": "Credits: https://harbourfest.example/2023/credits"},
               headers=p["bob"]).json()  # fmt: skip
    p2 = next(x for x in r["profiles"] if x["candidate"] == "p2")
    assert not p2["limitation"] and [x["field"] for x in p2["clues"]] == ["excerpt"]
    r = c.post(f"{base}/follow", json={"candidate": "p2", "clue": p2["clues"][0]["id"]}, headers=p["bob"]).json()
    assert r["result"]["outcome"] == "named" and r["result"]["independent"]


# ---------------------------------------------------------------- 1.171.0: titles, searched for before the person
FESTIVAL = """<html><head><title>Harbour Lights 2023</title></head><body><h2>Credits</h2>
<p>Harbour Lights was lit by Northline. Lighting assistant: Jane Doe.</p></body></html>"""
ORG_ONLY = """<html><head><title>Northline projects</title></head><body>
<p>Harbour Lights: a festival installation by Northline for the city of Hull, 2023.</p></body></html>"""
OTHER = "<html><body><p>Harbour views and lights for sale.</p></body></html>"


def searching(results_by_query):
    asked = []

    async def search(q):
        asked.append(q)
        return results_by_query.get(q, [])

    return search, asked


def work_result(results_by_query, pages, answers=None, facts=None):
    PAGES.update(pages)
    c = profile(**(facts or {"bio": "Lighting designer. Credits include “Harbour Lights” (2023)."}))
    clue = next(x for x in L.clues(c, answers=answers) if x["kind"] == "work")
    search, asked = searching(results_by_query)
    r = asyncio.run(L.follow(fetch, clue, names=["Jane Doe"], data=data_for(c), profile=L.profile_text(c), at="t",
                             search=search))  # fmt: skip
    return clue, r, asked


def test_a_title_is_searched_with_the_organisation_and_the_person_found_in_the_page():
    c = profile(bio="Lighting designer. Credits include “Harbour Lights” (2023).")
    assert L.organisations(c) == ["Northline"]
    q = '"Harbour Lights" "Northline"'
    clue, r, asked = work_result({q: [{"url": "https://other.example/x"}, {"url": "https://harbourfest.example/2023"},
                                      {"url": "https://www.instagram.com/p/1"}]},
                                 {"https://other.example/x": (200, OTHER), "https://harbourfest.example/2023": (200, FESTIVAL)})  # fmt: skip
    assert clue["value"] == "Harbour Lights" and clue["org"] == "Northline" and "“Harbour Lights”" in clue["quote"]
    assert asked == [q] and r["outcome"] == "named" and r["independent"]
    assert "Lighting assistant: Jane Doe" in r["passage"]["quote"] and r["record"]["query"] == q
    assert r["requests"] == 3  # one search, two pages read: the page without the title is passed over


def test_only_the_organisation_named_and_nothing_found():
    q = '"Harbour Lights" "Northline"'
    _, r, _ = work_result({q: [{"url": "https://northline.example/projects"}]},
                          {"https://northline.example/projects": (200, ORG_ONLY)})  # fmt: skip
    assert r["outcome"] == "org_only" and not r["supported"] and "the organisation's part is shown" in r["detail"]
    _, r, asked = work_result({}, {})
    assert r["outcome"] == "not_found" and asked == [q, '"Harbour Lights"'] and r["requests"] == 2
    _, r, asked = work_result({}, {}, answers=["Winter Lantern Parade"], facts={"bio": "Designer."})
    assert asked == ['"Winter Lantern Parade" "Northline"', '"Winter Lantern Parade"']
    c = profile()
    clue = {"id": "x", "kind": "work", "value": "Harbour Lights", "field": "bio", "quote": "", "org": ""}
    r = asyncio.run(L.follow(fetch, clue, names=["Jane Doe"], data=data_for(c), profile="", at="t"))
    assert r["outcome"] == "unreadable" and "web search" in r["detail"]


def test_answering_the_question_through_the_api(make_client, monkeypatch):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"]}).json()["id"]
    bare = {**cand("p1", "https://www.linkedin.com/in/janedoe", display_name="Jane Doe", headline="Designer at Northline"),
            "status": "open", "platform": "LinkedIn"}  # fmt: skip
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"p1": bare}))
    c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/p1/confirm", json={"capture": False}, headers=p["alice"])
    base = f"/api/cases/{case_id}/subjects/{sid}/leads"
    assert c.get(base, headers=p["bob"]).json()["profiles"][0]["question"].startswith("Do you know a project")
    r = c.post(f"{base}/answer", json={"candidate": "p1", "text": "Harbour Lights"}, headers=p["bob"]).json()
    clue = r["profiles"][0]["clues"][0]
    assert clue["kind"] == "work" and clue["field"] == "answer" and clue["org"] == "Northline"
    PAGES["https://northline.example/projects"] = (200, ORG_ONLY)
    search, _ = searching({'"Harbour Lights" "Northline"': [{"url": "https://northline.example/projects"}]})
    real = L.follow
    monkeypatch.setattr(L, "follow", lambda _fetch, clue, **kw: real(fetch, clue, **{**kw, "search": search}))
    r = c.post(f"{base}/follow", json={"candidate": "p1", "clue": clue["id"]}, headers=p["bob"]).json()
    assert r["result"]["outcome"] == "org_only"
    kept = c.post(f"{base}/{clue['id']}/keep", json={"candidate": "p1"}, headers=p["bob"])
    assert kept.status_code == 201 and kept.json()["evidence"] is None  # a note only: it says nothing of them
