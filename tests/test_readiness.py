"""Is the case ready to rely on? (1.167.0)"""

from __future__ import annotations

from argus.intel import readiness as Y
from argus.intel import review as R
from tests.test_disconfirm import cand
from tests.test_review import ACME, linkedin, team
from tests.test_subjects import create


def person(*cands, known=ACME):
    return {"id": "s1", "name": "Jane Doe", "data": {"known": known, "candidates": {c["id"]: c for c in cands}}}


def keys(result):
    return [(i["key"], i["severity"]) for i in result["issues"]]


def test_what_must_be_cleared_and_what_a_reader_should_know():
    shown = cand("c1", "https://github.com/jdoe", display_name="Jane Doe", bio="jane@example.org",
                 capture={"status": "done", "evidence_id": "cap_1"})  # fmt: skip
    pending = linkedin()
    pending["review"] = R.start(pending, person(pending)["data"], "Jane Doe", by="Argus", at="t0")
    legacy = cand("c3", "https://x.com/jd", display_name="Jane Doe", location="Leeds")  # before reviews: none
    typed = {**cand("c4", "https://janedoe.dev"), "confirmed_from_known": True}  # typed in as known
    likely = {**cand("c5", "https://bsky.app/jd", status="open"), "verdict": "likely"}
    captures = [{"id": "cap_1", "url": "https://github.com/jdoe", "integrity": {"intact": True}},
                {"id": "cap_2", "title": "Screenshot", "integrity": {"intact": False, "problems": ["a.png has changed"]}}]  # fmt: skip
    items = [{"id": "n1", "kind": "note", "data": {"coverage": {
        "role": "chief nurse", "organisation": "Acme", "period": "2019",
        "gap": {"summary": "Nothing searched covers 2019."},
        "sources": [{"name": "news", "status": "failed"}]}}}]  # fmt: skip
    r = Y.assess([person(shown, pending, legacy, typed, likely)], items, captures, "2026-12-08T10:00:00+00:00")
    assert keys(r) == [
        ("evidence_altered", "blocking"), ("review_pending", "blocking"),
        ("not_preserved", "warning"), ("not_shown", "warning"), ("not_preserved", "warning"),
        ("likely_open", "warning"), ("coverage_gap", "warning"), ("source_failed", "warning"),
    ]  # fmt: skip
    assert not r["ready"] and r["blocking"] == 2 and r["relied_on"] == 2  # the github account and the legacy one
    assert r["summary"] == "Not ready: 2 things must be cleared before the case is relied on."
    assert "awaits a second analyst" in r["issues"][1]["text"] and r["issues"][1]["action"] == "review"


def test_a_settled_review_is_ready_and_disputes_are_not():
    li = linkedin(capture={"status": "done", "evidence_id": "cap_1"})
    d = person(li)
    li["review"] = R.start(li, d["data"], "Jane Doe", by="Argus", at="t0")
    caps = [{"id": "cap_1", "url": li["url"], "integrity": {"intact": True}}]
    R.record(li, "not_theirs", "Another Jane Doe is the chief nurse.", who="b", name="bob", at="t1")
    assert keys(Y.assess([d], [], caps, "t"))[0] == ("review_disputed", "blocking")
    R.record(li, "theirs", "The register names her in the role.", who="c", name="carol", at="t2")
    r = Y.assess([d], [], caps, "t")
    assert r["ready"] and r["issues"] == [] and r["summary"] == "Ready: nothing to clear."
    li["hypotheses"] = {"evidence": [{"id": "hx_9"}]}
    assert keys(Y.assess([d], [], caps, "t")) == [("changed_since_review", "warning")]


def test_closing_needs_readiness_or_a_reason(make_client):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"], "city": "Leeds", "employer": "Acme"}).json()["id"]
    open_ = {**linkedin(), "status": "open", "score": 60}
    for k in ("decided_by", "decided_ref", "note"):
        open_.pop(k)
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"c2": open_}))
    c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/c2/confirm", json={"capture": False}, headers=p["alice"])
    r = c.get(f"/api/cases/{case_id}/readiness").json()
    assert not r["ready"] and [i["key"] for i in r["issues"]] == ["review_pending", "not_preserved"]
    refused = c.patch(f"/api/cases/{case_id}", json={"status": "closed"}, headers=p["alice"])
    assert refused.status_code == 409 and refused.json()["detail"]["readiness"]["blocking"] == 1
    assert c.patch(f"/api/cases/{case_id}", json={"status": "closed", "close_reason": "short"},
                   headers=p["alice"]).status_code == 409  # fmt: skip
    report = c.get(f"/api/cases/{case_id}/report.html").text
    assert "Ready to rely on?" in report and "Not cleared (1)" in report
    closed = c.patch(f"/api/cases/{case_id}", json={"status": "closed", "close_reason": "The client withdrew the "
                                                    "instruction; no report goes out."}, headers=p["alice"])  # fmt: skip
    assert closed.status_code == 200 and closed.json()["status"] == "closed"
    again = c.get(f"/api/cases/{case_id}/readiness").json()
    assert again["closed_before_ready"]["by"] == "alice" and "withdrew" in again["closed_before_ready"]["reason"]
    assert "Closed before it was ready" in c.get(f"/api/cases/{case_id}/report.html").text
    # a ready case closes without a reason
    other = c.post("/api/cases", json={"title": "Other", "purpose": "Due diligence ticket DD-4", "confirmed": True},
                   headers=p["bob"]).json()["id"]  # fmt: skip
    assert c.patch(f"/api/cases/{other}", json={"status": "closed"}, headers=p["bob"]).status_code == 200
