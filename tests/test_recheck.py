"""Re-checking findings marked theirs: are they still what was confirmed? (1.168.0)"""

from __future__ import annotations

import asyncio

from argus.intel import account_watch as W
from argus.intel import recheck as RC
from argus.intel import review as R
from tests.test_disconfirm import cand
from tests.test_review import team
from tests.test_subjects import create

PRESERVED = ("Acme Health staff. Jane Doe is the chief nurse at Acme Health in Leeds, responsible for the "
             "nursing workforce, patient safety and the training of new staff across three hospitals.")  # fmt: skip


def gh(**extra):
    return {**cand("c1", "https://github.com/jdoe", display_name="Jane Doe", location="Leeds", website="https://janedoe.dev"),
            "platform": "GitHub", **extra}  # fmt: skip


def page(**extra):
    return {**cand("c2", "https://acme.example/staff", kind="page"), **extra}


def run(c, observe=None, text=None, status=200, preserved=PRESERVED):
    async def reader(http, url):
        return status, text or ""

    async def go():
        if observe is not None:
            original = W.observe

            async def fake(http, platform, handle):
                return observe

            W.observe = fake
            try:
                return await RC.check(None, c, preserved=preserved, names=["Jane Doe"], platforms=[], at="2026-12-08T10:00:00",
                                      page_reader=reader)  # fmt: skip
            finally:
                W.observe = original
        return await RC.check(None, c, preserved=preserved, names=["Jane Doe"], platforms=[], at="2026-12-08T10:00:00",
                              page_reader=reader)  # fmt: skip

    return asyncio.run(go())


def test_an_account_renamed_is_a_material_change_and_reopens_the_review():
    c = gh()
    same = run(
        c, W.Observation(True, {"display_name": "Jane Doe", "location": "Leeds", "website": "https://janedoe.dev"})
    )
    assert same["state"] == "unchanged" and not RC.apply(c, same)
    moved = run(
        c, W.Observation(True, {"display_name": "Jane Doe", "location": "York", "website": "https://janedoe.dev"})
    )
    assert moved["state"] == "changed" and not moved["material"]  # a new town doesn't question whose it is
    assert not RC.apply(c, moved) and "review" not in c
    renamed = run(c, W.Observation(True, {"display_name": "J. Smith", "location": "York",
                                          "website": "https://jsmith.example"}))  # fmt: skip
    assert renamed["material"] and [x["text"] for x in renamed["changes"]] == [
        "Name: “Jane Doe” → “J. Smith”",
        "Website: “https://janedoe.dev” → “https://jsmith.example”",
    ]
    assert RC.apply(c, renamed) and c["review"]["state"] == "pending"
    assert c["review"]["reasons"][0]["why"].startswith("Re-checked 2026-12-08: Name: “Jane Doe” → “J. Smith”")
    # reported once: next time it is compared with what was seen now
    again = run(
        c, W.Observation(True, {"display_name": "J. Smith", "location": "York", "website": "https://jsmith.example"})
    )
    assert again["state"] == "unchanged" and len(c["recheck"]["history"]) == 2


def test_gone_only_after_two_checks_and_a_review_in_progress_gets_the_reason():
    c = gh()
    first = run(c, W.Observation(False))
    assert first["state"] == "missing"
    RC.apply(c, first)
    second = run(c, W.Observation(False))
    assert second["state"] == "gone" and not second["material"]
    RC.apply(c, second)
    assert c["recheck"]["label"] == "Gone" and c["recheck"]["history"][-1]["state"] == "gone"
    p = page(review={"state": "pending", "reasons": [{"key": "contact", "why": "x"}], "reviews": []})
    edited = run(p, text="Acme Health staff. Our new chief nurse is John Roe.")
    assert edited["material"] and [x["field"] for x in edited["changes"]] == ["text", "name"]
    assert not RC.apply(p, edited) and [r["key"] for r in p["review"]["reasons"]] == ["contact", "recheck"]
    assert run(p, text="Acme Health staff. Our new chief nurse is John Roe.")["material"] is False  # already reported
    assert run(page(), status=404)["state"] == "missing"
    assert run(page(), text=PRESERVED + " Updated 2026.")["state"] == "unchanged"
    assert run(page(), preserved=None)["detail"] == "The page is there; no preserved copy to compare it with"


def test_recheck_through_the_api(make_client, monkeypatch):
    c = make_client(monitors_enabled="false")
    p = team(c)
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True},
                     headers=p["alice"]).json()["id"]  # fmt: skip
    sid = create(c, case_id, known={"names": ["Jane Doe"], "city": "Leeds"}).json()["id"]
    found = {**gh(), "status": "open", "score": 70}
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update({"c1": found}))
    c.post(f"/api/cases/{case_id}/subjects/{sid}/candidates/c1/confirm", json={"capture": False}, headers=p["alice"])

    def agreed(row, d):  # a second analyst agreed it is theirs
        d["candidates"]["c1"]["review"]["state"] = "agreed"

    c.portal.call(c.app.state.subjects.change, sid, agreed)
    seen = []

    async def fake_check(http, cand_, **kw):
        seen.append((cand_["id"], kw["preserved"], kw["names"]))
        return {"state": "changed", "how": "account", "material": True, "at": kw["at"],
                "changes": [{"field": "display_name", "material": True, "text": "Name: “Jane Doe” → “J. Smith”"}],
                "now": {"display_name": "J. Smith"}}  # fmt: skip

    monkeypatch.setattr(RC, "check", fake_check)
    r = c.post(f"/api/cases/{case_id}/subjects/{sid}/recheck", headers=p["bob"])
    assert r.status_code == 200, r.text
    assert r.json()["checked"] == 1 and r.json()["reopened"] == ["c1"] and seen == [("c1", None, ["Jane Doe"])]
    subject = c.get(f"/api/cases/{case_id}/subjects/{sid}").json()
    finding = next(x for x in subject["candidates"] if x["id"] == "c1")
    assert finding["recheck"]["label"] == "Changed since confirmed" and finding["review"]["state"] == "pending"
    ready = c.get(f"/api/cases/{case_id}/readiness").json()
    assert "review_pending" in [i["key"] for i in ready["issues"]]
    assert R.STATES["pending"] in str(c.get(f"/api/cases/{case_id}/reviews").json())


def test_a_finding_gone_is_flagged_in_the_readiness():
    from argus.intel import readiness as Y

    kept = {**gh(capture={"status": "done", "evidence_id": "cap_1"}), "recheck": {"state": "gone", "at": "2026-12-08"}}
    lost = {**page(), "status": "confirmed", "recheck": {"state": "gone", "at": "2026-12-08"}}
    person = {"id": "s1", "name": "Jane Doe", "data": {"known": {"names": ["Jane Doe"], "city": "Leeds"},
                                                         "candidates": {"c1": kept, "c2": lost}}}  # fmt: skip
    r = Y.assess([person], [], [{"id": "cap_1", "url": kept["url"], "integrity": {"intact": True}}], "t")
    gone = [i for i in r["issues"] if i["key"] == "gone"]
    assert [i["action"] for i in gone] == [None, "history"] and "never preserved" in gone[1]["text"]
    assert "not_preserved" not in [i["key"] for i in r["issues"]]  # nothing left to capture
