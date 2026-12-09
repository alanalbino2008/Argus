"""Grading findings: source reliability (A to F) and credibility that it is theirs (1 to 6). (1.169.0)"""

from __future__ import annotations

from argus.intel import grading as G
from argus.intel import hypotheses as H
from tests.test_disconfirm import cand
from tests.test_review import ACME, linkedin, team
from tests.test_subjects import create


def data(*cands, known=ACME):
    return {"known": known, "candidates": {c["id"]: c for c in cands}}


def test_source_reliability_by_where_it_came_from():
    def letter(**c):
        return G.source_reliability({"kind": "page", **c})[0]

    assert letter(kind="record", source="professional_registers", facts={"record": "Nursing register"}) == "B"
    assert letter(kind="record", source="hibp", facts={"record": "Data breach"}) == "D"
    assert letter(kind="record", source="domain_registrations", facts={"record": "Domain registration"}) == "C"
    assert letter(kind="profile", source="username_hunter") == "C"
    assert letter(source="news_mentions") == "C"
    assert letter(source="web_mentions") == "D"
    assert letter(source="page_archive") == "B"
    assert letter(kind="email", source="") == "F"


def test_credibility_from_the_competing_hypotheses():
    assert G.credibility({"evidence": []})[0] == "6"
    shared = {"what": "same name", "kind": "both", "strength": "weak", "supports": ["unresolved"], "weakens": []}
    assert G.credibility({"leading": "unresolved", "evidence": [shared]})[0] == "3"
    other = {"what": "born 1970", "kind": "someone_else", "strength": "moderate", "supports": ["namesake"],
             "weakens": ["same"]}  # fmt: skip
    assert G.credibility({"leading": "unresolved", "evidence": [shared, other]})[0] == "4"
    assert G.credibility({"leading": "namesake", "evidence": [other]})[0] == "5"
    strong = {"what": "known email", "kind": "only_them", "strength": "strong", "supports": ["same"],
              "weakens": ["namesake"]}  # fmt: skip
    assert G.credibility({"leading": "same", "evidence": [strong]})[0] == "2"
    # two details of the same finding are one source, not two
    one = G.credibility({"leading": "same", "evidence": [strong, {**strong, "what": "known phone"}]})
    assert one[0] == "2" and "one source" in one[1]
    record = {"what": "Crossref credits her", "kind": "analyst", "strength": "strong", "supports": ["same"],
              "weakens": ["namesake"], "source": "https://doi.org/10.1000/x1", "id": "hx_1"}  # fmt: skip
    assert G.credibility({"leading": "same", "evidence": [strong, record]})[0] == "1"
    # their own site repeats the claim: still one source
    mine = {**record, "source": "https://janedoe.dev/about", "id": "hx_2"}
    data = {"known": {"websites": ["janedoe.dev"]}, "candidates": {}}
    assert G.credibility({"leading": "same", "evidence": [strong, mine]}, data)[0] == "2"
    assert G.credibility({"leading": "same", "evidence": [strong, {**record, "independent": False}]})[0] == "2"
    assert G.credibility({"leading": "same", "evidence": [strong, record, other]})[0] == "2"  # something against


def test_a_finding_graded_and_the_analyst_overrides_it():
    li = {**linkedin(), "source": "profile_enricher"}
    g = G.grade(li, data(li), "Jane Doe")
    assert g["reliability"] == "C" and g["set_by"] == "Argus" and g["code"] == g["suggested"]["code"]
    assert g["credibility"] == "3"  # name, town and employer: a namesake at Acme would fit as well
    li["grading"] = G.own_grade("b", "2", "Checked with the employer's HR team", by="alice", at="2026-12-08T10:00:00")
    g = G.grade(li, data(li), "Jane Doe")
    assert g["code"] == "B2" and g["set_by"] == "alice" and g["suggested"]["code"] == "C3"
    for bad in (("G", "2", "long enough reason"), ("B", "7", "long enough reason"), ("B", "2", "short")):
        try:
            G.own_grade(*bad, by="a", at="t")
        except G.GradingError:
            continue
        raise AssertionError(bad)
    assert "A completely reliable" in G.legend() and "6 truth cannot be judged" in G.legend()


def test_evidence_from_a_doubtful_source_counts_for_less():
    def weighed(reliability):
        e = H.new_evidence("The HR team confirmed she works there", "same", "strong", "", by="alice", at="2026-12-08",
                           eid="hx_1", reliability=reliability)  # fmt: skip
        c = {**linkedin(), "hypotheses": {"evidence": [e]}}
        return H.weigh(c, data(c), "Jane Doe")

    assert weighed("")["weights"]["same"] == 3 and weighed("B")["weights"]["same"] == 3
    rumour = weighed("e")
    assert rumour["weights"]["same"] == 2 and rumour["evidence"][-1]["reliability"] == "E"
    try:
        H.new_evidence("text here", "same", "strong", "", by="a", at="t", eid="x", reliability="Z")
    except H.EvidenceError:
        pass
    else:
        raise AssertionError("Z accepted")


def test_grading_through_the_api_and_in_the_report(make_client):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"], "city": "Leeds"}).json()["id"]
    found = {**cand("c1", "https://github.com/jdoe", status="open", display_name="Jane Doe", location="Leeds"),
             "platform": "GitHub", "score": 70, "source": "github_hunter"}  # fmt: skip
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"c1": found}))
    c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/c1/confirm", json={"capture": False}, headers=p["alice"])
    path = f"/api/cases/{case_id}/subjects/{sid}/candidates/c1/grading"
    g = c.get(path, headers=p["alice"]).json()
    assert g["set_by"] == "Argus" and g["reliability"] == "C" and g["scales"]["reliability"]["A"]
    subject = c.get(f"/api/cases/{case_id}/subjects/{sid}", headers=p["alice"]).json()
    assert next(x for x in subject["candidates"] if x["id"] == "c1")["graded"]["code"] == g["code"]
    assert c.put(path, json={"reliability": "B", "credibility": "9", "why": "A long enough reason"},
                 headers=p["bob"]).status_code == 422  # fmt: skip
    r = c.put(path, json={"reliability": "B", "credibility": "2", "why": "The account's email is on her CV"},
              headers=p["bob"])  # fmt: skip
    assert r.status_code == 200, r.text
    assert r.json()["code"] == "B2" and r.json()["set_by"] == "bob"
    report = c.get(f"/api/cases/{case_id}/report.html", headers=p["alice"])
    assert report.status_code == 200, report.text
    assert "B2" in report.text and "The account&#x27;s email is on her CV" in report.text and "Admiralty" in report.text
    assert c.delete(path, headers=p["bob"]).json()["code"] == g["code"]
    assert c.put(path, json={"reliability": "A", "credibility": "1", "why": "A viewer can't grade"},
                 headers=p["vic"]).status_code == 403  # fmt: skip


def test_a_finding_graded_doubtful_is_flagged_in_the_readiness():
    from argus.intel import readiness as Y

    li = {**linkedin(), "review": {"state": "agreed", "reasons": [], "reviews": []},
          "grading": G.own_grade("C", "4", "Her CV says she left Acme in 2019", by="bob", at="2026-12-08")}  # fmt: skip
    person = {"id": "s1", "name": "Jane Doe", "data": data(li)}
    issue = next(i for i in Y.assess([person], [], [], "t")["issues"] if i["key"] == "graded_doubtful")
    assert issue["severity"] == "warning" and issue["action"] == "grade" and "graded it C4: doubtful" in issue["text"]
