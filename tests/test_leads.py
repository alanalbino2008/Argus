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


async def fetch(url, headers, body=None):
    calls.append(url if body is None else f"POST {url}")
    return PAGES.get(url if body is None else f"POST {url} {body}", (404, ""))


def run(clue, c=None, excerpt=""):
    c = c or profile()
    return asyncio.run(L.follow(fetch, clue, names=["Jane Doe"], data=data_for(c), profile=L.profile_text(c, excerpt),
                                at="2026-12-09T10:00:00"))  # fmt: skip


def clue_of(kind, value, field="bio", **extra):
    return {"id": L.clue_id(kind, value), "kind": kind, "value": value, "field": field, "quote": value, **extra}


def test_clues_are_taken_word_for_word_from_the_profile():
    found = L.clues(profile(links=["https://www.instagram.com/janedoe", "https://janedoe.dev"]))
    kinds = {(c["kind"], c["value"]) for c in found}
    assert kinds == {("doi", DOI), ("orcid", ORCID_ID), ("site", "https://janedoe.dev"),  # one site, no Instagram
                     ("grant", "Northline")}  # fmt: skip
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
    assert "Jane Doe" in r["passage"]["quote"] and len(r["passage"]["sha256"]) == 64 and r["requests"] == 2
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
    assert {x["kind"] for x in by["p1"]["clues"]} == {"doi", "orcid", "site", "grant"}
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
    assert r["requests"] == 4  # OpenAlex, one search, two pages read: the page without the title is passed over


def test_only_the_organisation_named_and_nothing_found():
    q = '"Harbour Lights" "Northline"'
    _, r, _ = work_result({q: [{"url": "https://northline.example/projects"}]},
                          {"https://northline.example/projects": (200, ORG_ONLY)})  # fmt: skip
    assert r["outcome"] == "org_only" and not r["supported"] and "the organisation's part is shown" in r["detail"]
    _, r, asked = work_result({}, {})
    assert r["outcome"] == "not_found" and asked == [q, '"Harbour Lights"'] and r["requests"] == 3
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


# ---------------------------------------------------------------- 1.173.0: a copy of the profile the analyst saved
SAVED = """<!DOCTYPE html>
<!-- saved from url=(0038)https://www.linkedin.com/in/janedoe/ -->
<html><head><title>Jane Doe | LinkedIn</title></head><body>
<h1>Jane Doe</h1><h2>About</h2><p>Lighting designer at Northline. Our paper: https://doi.org/10.1000/harbour.2021.7</p>
<h2>Featured</h2><p><a href="https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fharbourfest.example%2F2023%2Fcredits&urlhash=x">Harbour Lights credits</a></p>
<p><a href="https://www.linkedin.com/in/someone-else">Someone else</a></p></body></html>"""


def test_a_saved_page_gives_clues_with_where_they_are():
    from argus.intel import documents as D

    doc = D.read_html(SAVED, "https://www.linkedin.com/in/janedoe")
    page = L.saved_page(doc, "https://www.linkedin.com/in/janedoe", SAVED)
    assert not page["warnings"]  # saved from the profile itself (trailing slash and www ignored)
    assert page["saved_from"].startswith("https://www.linkedin.com/in/janedoe")
    bare = cand("p1", "https://www.linkedin.com/in/janedoe", display_name="Jane Doe")
    found = {c["kind"]: c for c in L.clues(bare, page=page)}
    assert found["doi"]["value"] == "10.1000/harbour.2021.7" and found["doi"]["field"] == "saved page"
    assert "About" in found["doi"]["where"]
    # the outbound link behind LinkedIn's redirect is the clue, the other profile isn't
    assert found["site"]["value"] == "https://harbourfest.example/2023/credits"
    assert "Featured" in found["site"]["where"]
    # what the page says is the profile's own wording: a page repeating it isn't independent support
    assert L.copied("Lighting designer at Northline. Our paper", L.profile_text(bare, page=page))


def test_a_saved_page_from_elsewhere_or_a_sign_in_page_is_flagged():
    from argus.intel import documents as D

    other = SAVED.replace("in/janedoe/", "in/jdoe-77/")
    page = L.saved_page(D.read_html(other, "x"), "https://www.linkedin.com/in/janedoe", other)
    assert "not from the profile" in page["warnings"][0]
    wall = "<html><body><p>Join now to see Jane's full profile. Sign in</p></body></html>"
    page = L.saved_page(D.read_html(wall, "x"), "https://www.linkedin.com/in/janedoe", wall)
    assert "sign-in page" in page["warnings"][0]
    assert L.unwrap("https://l.instagram.com/?u=https%3A%2F%2Fjanedoe.dev%2F&e=x") == "https://janedoe.dev/"
    assert (
        L.unwrap("https://janedoe.dev/?url=https://elsewhere.example")
        == "https://janedoe.dev/?url=https://elsewhere.example"
    )


def test_uploading_a_saved_page_through_the_api(make_client, monkeypatch):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"]}).json()["id"]
    walled = {**cand("p1", "https://www.linkedin.com/in/janedoe"), "status": "open", "platform": "LinkedIn"}
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"p1": walled}))
    c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/p1/confirm", json={"capture": False}, headers=p["alice"])
    base = f"/api/cases/{case_id}/subjects/{sid}/leads"
    assert "Upload a copy" in c.get(base, headers=p["bob"]).json()["profiles"][0]["limitation"]
    upload = {"file": ("Jane Doe _ LinkedIn.html", SAVED.encode(), "text/html")}
    assert c.post(f"{base}/page", data={"candidate": "p1"}, files=upload, headers=p["vic"]).status_code == 403
    bad = c.post(f"{base}/page", data={"candidate": "p1"}, files={"file": ("x.png", b"\x89PNG....", "image/png")},
                 headers=p["bob"])  # fmt: skip
    assert bad.status_code == 422
    late = c.post(f"{base}/page", data={"candidate": "p1", "saved_on": "2999-01-01"}, files=upload, headers=p["bob"])
    assert late.status_code == 422
    r = c.post(f"{base}/page", data={"candidate": "p1", "saved_on": "2026-11-30"}, files=upload, headers=p["bob"])
    assert r.status_code == 201, r.text
    prof = r.json()["profiles"][0]
    assert not prof["limitation"] and prof["page"]["saved_on"] == "2026-11-30" and "text" not in prof["page"]
    assert {x["kind"] for x in prof["clues"]} == {"doi", "site"}
    # the file is in the case's evidence, hashed like any upload
    ev = c.get(f"/api/evidence/{prof['page']['capture']}", headers=p["alice"]).json()
    assert ev["digest"] == prof["page"]["digest"]
    real = L.follow
    monkeypatch.setattr(L, "follow", lambda _fetch, clue, **kw: real(fetch, clue, **kw))
    site = next(x for x in prof["clues"] if x["kind"] == "site")
    r = c.post(f"{base}/follow", json={"candidate": "p1", "clue": site["id"]}, headers=p["bob"]).json()
    assert r["result"]["outcome"] == "named" and r["result"]["independent"]
    kept = c.post(f"{base}/{site['id']}/keep", json={"candidate": "p1"}, headers=p["bob"]).json()
    items = c.get(f"/api/cases/{case_id}", headers=p["alice"]).json()["items"]
    note = next(i for i in items if i["id"] == kept["item_id"])
    assert (
        prof["page"]["capture"] in note["body"] and "saved page, under" in note["body"] and "30/11" not in note["body"]
    )
    r = c.delete(f"{base}/page/p1", headers=p["bob"])
    assert r.status_code == 200 and r.json()["profiles"][0]["page"] is None
    assert c.delete(f"{base}/page/p1", headers=p["bob"]).status_code == 404


# ---------------------------------------------------------------- 1.174.0: OpenAlex and public funders
def _work(title, authors, year=2021, doi=DOI):
    return {"id": "https://openalex.org/W1", "doi": f"https://doi.org/{doi}", "title": title, "publication_year": year,
            "authorships": [{"author": {"display_name": n}, "raw_author_name": raw or n,
                             "institutions": [{"display_name": i} for i in insts]} for n, raw, insts in authors]}  # fmt: skip


def test_openalex_says_where_they_were_when_it_was_published():
    PAGES[f"https://api.openalex.org/works/doi:{DOI}"] = (200, json.dumps(_work("Harbour Lights", [
        ("Sam Lee", "", ["Leeds Beckett University"]), ("Jane Doe", "", ["Northline"])])))  # fmt: skip
    try:
        r = run(clue_of("doi", DOI))
        assert r["outcome"] == "credited" and "OpenAlex lists them at Northline in 2021" in r["detail"]
        assert r["org_match"] and r["dated"] == [{"org": "Northline", "year": "2021", "source": "OpenAlex",
                                                  "url": "https://openalex.org/W1", "what": "affiliation on a publication"}]  # fmt: skip
        assert r["requests"] == 2 and r["record"]["openalex"] == "https://openalex.org/W1"
        # elsewhere: the profile doesn't name it
        PAGES[f"https://api.openalex.org/works/doi:{DOI}"] = (200, json.dumps(_work("Harbour Lights", [
            ("Jane Doe", "", ["University of Hull"])], year=2014)))  # fmt: skip
        r = run(clue_of("doi", DOI))
        assert "at University of Hull in 2014, which their profile doesn't name" in r["detail"] and not r["org_match"]
        # initials only, but at the organisation their profile names: strong
        initials = json.loads(json.dumps(CROSSREF))
        initials["message"]["author"][1]["given"] = "J."
        PAGES[f"https://api.crossref.org/works/{DOI}"] = (200, json.dumps(initials))
        PAGES[f"https://api.openalex.org/works/doi:{DOI}"] = (200, json.dumps(_work("Harbour Lights", [
            ("J. Doe", "J. Doe", ["Northline"])])))  # fmt: skip
        r = run(clue_of("doi", DOI))
        assert r["initials"] and r["org_match"] and L.strength(r) == "strong"
    finally:
        PAGES[f"https://api.crossref.org/works/{DOI}"] = (200, json.dumps(CROSSREF))
        PAGES.pop(f"https://api.openalex.org/works/doi:{DOI}", None)


def test_a_doi_crossref_doesnt_know_is_looked_for_at_openalex():
    doi = "10.5281/zenodo.123"  # a DataCite DOI: not at Crossref
    PAGES[f"https://api.openalex.org/works/doi:{doi}"] = (
        200,
        json.dumps(_work("Dataset", [("Jane Doe", "", [])], doi=doi)),
    )
    try:
        r = run(clue_of("doi", doi))
        assert r["outcome"] == "credited" and r["reliability"] == "C" and r["record"]["source"] == "OpenAlex"
        assert "Crossref has no record" in r["detail"] and "no institution" in r["detail"] and r["requests"] == 2
    finally:
        PAGES.pop(f"https://api.openalex.org/works/doi:{doi}")
    assert "OpenAlex has no record" in run(clue_of("doi", "10.1000/missing"))["detail"]


def test_a_title_is_found_among_publications_without_a_search_key():
    from urllib.parse import urlencode

    title = "Light in Public Space: a field study"
    q = urlencode({"filter": "title.search:Light in Public Space a field study", "per-page": "5",
                   "select": "id,doi,title,publication_year,authorships,primary_location"})  # fmt: skip
    url = f"https://api.openalex.org/works?{q}"
    PAGES[url] = (200, json.dumps({"results": [_work("Light in public space - a field study?", [("Jane Doe", "", ["Northline"])], 2019),
                                               _work("Light in Public Space", [("X Y", "", [])])]}))  # fmt: skip
    try:
        r = run(clue_of("work", title, org="Northline"))
        assert r["outcome"] == "credited" and r["independent"] and r["requests"] == 1
        assert "credits Jane Doe (2019)" in r["detail"] and r["org_match"] and r["dated"][0]["year"] == "2019"
        PAGES[url] = (200, json.dumps({"results": [_work(title, [("Sam Lee", "", [])])]}))
        r = run(clue_of("work", title, org="Northline"))
        assert r["outcome"] == "not_credited" and "none crediting Jane Doe" in r["detail"]
    finally:
        PAGES.pop(url)
    r = run(clue_of("work", title, org="Northline"))
    assert r["outcome"] == "unreadable" and "checked at OpenAlex" in r["detail"]


GTR_PEOPLE = {"person": [
    {"id": "P1", "firstName": "Jane", "surname": "Doe", "links": {"link": [
        {"rel": "EMPLOYED", "href": "http://gtr.ukri.org/gtr/api/organisations/O1"},
        {"rel": "PI_PER", "href": "http://gtr.ukri.org/gtr/api/projects/J1"}]}},
    {"id": "P2", "firstName": "Janet", "surname": "Doe", "links": {"link": []}}]}  # fmt: skip
GTR_PROJECT = {"title": "Lighting for wellbeing", "links": {"link": [{"rel": "FUND", "start": 1530399600000,
                                                                       "end": 1675123200000}]}}  # fmt: skip


def test_a_grant_at_the_organisation_their_profile_names():
    gtr = {
        "https://gtr.ukri.org/gtr/api/persons?q=Jane+Doe&s=10": (200, json.dumps(GTR_PEOPLE)),
        "https://gtr.ukri.org/gtr/api/organisations/O1": (200, json.dumps({"name": "NORTHLINE LTD"})),
        "https://gtr.ukri.org/gtr/api/projects/J1": (200, json.dumps(GTR_PROJECT)),
    }
    PAGES.update(gtr)
    try:
        clue = next(c for c in L.clues(profile()) if c["kind"] == "grant")
        assert clue["value"] == "Northline" and clue["field"] == "headline"
        r = run(clue)
        assert r["outcome"] == "named" and r["independent"] and r["reliability"] == "B" and r["requests"] == 3
        assert (
            "UKRI Gateway to Research lists Jane Doe at NORTHLINE LTD on “Lighting for wellbeing” (2018-06-30 to 2023-01-31)"
            in r["detail"]
        )
        assert r["dated"][0]["start"] == "2018-06-30" and r["record"]["url"] == "https://gtr.ukri.org/person/P1"
        PAGES["https://gtr.ukri.org/gtr/api/organisations/O1"] = (200, json.dumps({"name": "Southgate plc"}))
        nih = json.dumps({"criteria": {"pi_names": [{"first_name": "Jane", "last_name": "Doe"}], "org_names": ["Northline"]},
                          "limit": 5, "include_fields": ["ApplId", "ProjectTitle", "PrincipalInvestigators", "Organization",
                                                         "FiscalYear", "ProjectStartDate", "ProjectEndDate"]})  # fmt: skip
        PAGES[f"POST {L.NIH} {nih}"] = (200, json.dumps({"results": [{"appl_id": 77, "project_title": "Night light",
            "principal_investigators": [{"first_name": "JANE", "last_name": "DOE", "full_name": "JANE  DOE"}],
            "organization": {"org_name": "NORTHLINE RESEARCH INSTITUTE"}, "project_start_date": "2020-01-01T00:00:00"}]}))  # fmt: skip
        r = run(clue)
        assert r["outcome"] == "named" and r["record"]["source"] == "NIH RePORTER" and r["requests"] == 3
        assert r["record"]["url"] == "https://reporter.nih.gov/project-details/77" and "2020-01-01" in r["detail"]
        PAGES.pop(f"POST {L.NIH} {nih}")
        r = run(clue)
        assert r["outcome"] == "not_found" and "says nothing against them" in r["detail"]
    finally:
        for k in gtr:
            PAGES.pop(k, None)


# ---------------------------------------------------------------- 1.176.0: re-checking what kept leads rest on
def test_a_kept_lead_is_read_again():
    c = profile()
    clue = clue_of("doi", DOI)
    kept = run(clue)
    again = asyncio.run(L.recheck(fetch, clue, kept, names=["Jane Doe"], data=data_for(c), profile="", at="t2"))
    assert again["state"] == "unchanged" and not again["material"]
    dropped = json.loads(json.dumps(CROSSREF))
    dropped["message"]["author"] = dropped["message"]["author"][:1]
    PAGES[f"https://api.crossref.org/works/{DOI}"] = (200, json.dumps(dropped))
    try:
        again = asyncio.run(L.recheck(fetch, clue, kept, names=["Jane Doe"], data=data_for(c), profile="", at="t3"))
        assert again["state"] == "changed" and again["material"] and again["outcome"] == "not_credited"
        stored = {**kept}
        assert L.keep_recheck(stored, again) and not L.keep_recheck(stored, again)  # a change is reported once
        assert stored["recheck"]["history"][0]["state"] == "changed"
        PAGES[f"https://api.crossref.org/works/{DOI}"] = (503, "")
        again = asyncio.run(L.recheck(fetch, clue, kept, names=["Jane Doe"], data=data_for(c), profile="", at="t4"))
        assert again["state"] == "unknown" and not again["material"]
    finally:
        PAGES[f"https://api.crossref.org/works/{DOI}"] = (200, json.dumps(CROSSREF))


def test_a_title_found_on_the_web_is_read_again_on_the_same_page():
    clue = clue_of("work", "Harbour Lights", org="Northline")
    kept = {"record": {"url": "https://harbourfest.example/2023", "source": "web page"}, "independent": True,
            "passage": {"sha256": "old"}}  # fmt: skip
    PAGES["https://harbourfest.example/2023"] = (200, FESTIVAL)
    try:
        again = asyncio.run(
            L.recheck(fetch, clue, kept, names=["Jane Doe"], data=data_for(profile()), profile="", at="t")
        )
        assert again["state"] == "reworded" and again["requests"] == 1 and not again["material"]
        PAGES["https://harbourfest.example/2023"] = (200, FESTIVAL.replace("Jane Doe", "Sam Lee"))
        again = asyncio.run(
            L.recheck(fetch, clue, kept, names=["Jane Doe"], data=data_for(profile()), profile="", at="t")
        )
        assert again["state"] == "changed" and "no longer names Jane Doe" in again["detail"]
        PAGES["https://harbourfest.example/2023"] = (404, "")
        again = asyncio.run(
            L.recheck(fetch, clue, kept, names=["Jane Doe"], data=data_for(profile()), profile="", at="t")
        )
        assert again["state"] == "changed" and "is gone" in again["detail"]
    finally:
        PAGES.pop("https://harbourfest.example/2023", None)


def test_the_recheck_reads_kept_leads_and_reopens_the_review(make_client, monkeypatch):
    from argus.intel import recheck as RC

    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"]}).json()["id"]
    c.portal.call(c.app.state.subjects.change, sid,
                  lambda row, d: d["candidates"].update({"p1": {**profile(), "status": "open", "score": 60}}))  # fmt: skip
    c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/p1/confirm", json={"capture": False}, headers=p["alice"])
    real = L.follow
    monkeypatch.setattr(L, "follow", lambda _fetch, clue, **kw: real(fetch, clue, **kw))

    async def unchanged(http, cand, **kw):
        return {"state": "unchanged", "how": "page", "changes": [], "material": False, "at": kw["at"]}

    monkeypatch.setattr(RC, "check", unchanged)
    base = f"/api/cases/{case_id}/subjects/{sid}"
    doi = L.clue_id("doi", DOI)
    c.post(f"{base}/leads/follow", json={"candidate": "p1", "clue": doi}, headers=p["bob"])
    assert c.post(f"{base}/leads/{doi}/keep", json={"candidate": "p1"}, headers=p["bob"]).json()["evidence"]
    assert c.get(base, headers=p["bob"]).json()["kept_leads"] == 1
    r = c.post(f"{base}/recheck", headers=p["bob"]).json()
    assert (
        r["lead_counts"] == {"unchanged": 1}
        and r["reopened"] == []
        and "1 kept lead: 1 still supports it" in r["summary"]
    )
    # the second review was done: a record that no longer supports it sends it back
    c.portal.call(
        c.app.state.subjects.change, sid, lambda row, d: d["candidates"]["p1"]["review"].update(state="approved")
    )
    dropped = json.loads(json.dumps(CROSSREF))
    dropped["message"]["author"] = dropped["message"]["author"][:1]
    PAGES[f"https://api.crossref.org/works/{DOI}"] = (200, json.dumps(dropped))
    try:
        r = c.post(f"{base}/recheck", headers=p["bob"]).json()
    finally:
        PAGES[f"https://api.crossref.org/works/{DOI}"] = (200, json.dumps(CROSSREF))
    assert r["lead_counts"] == {"changed": 1} and r["reopened"] == ["p1"]
    subject = c.get(base, headers=p["bob"]).json()
    review = next(x for x in subject["candidates"] if x["id"] == "p1")["review"]
    assert review["reasons"][0]["key"] == "lead_recheck" and "no longer supports it" in review["reasons"][0]["why"]
    lead = next(x for x in c.get(f"{base}/leads", headers=p["bob"]).json()["profiles"][0]["clues"] if x["id"] == doi)
    assert lead["result"]["recheck"]["label"] == "No longer supports it"
