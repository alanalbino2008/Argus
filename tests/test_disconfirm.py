"""Challenging a finding: the evidence that would show it is wrong (1.161.0)."""

from __future__ import annotations

from datetime import date

from argus.accounts import connectors
from argus.intel import disconfirm as X
from tests.test_legal_sources import set_key
from tests.test_subjects import create
from tests.test_time_window import Engines

KNOWN = {"names": ["Jane Doe"], "usernames": [], "emails": [], "phones": [], "websites": [], "city": "Leeds",
         "employer": "", "birth_year": 1984, "utc_offset": None, "schools": [], "past_employers": [],
         "profiles": ["https://github.com/jdoe"]}  # fmt: skip


def cand(cid, value, *, kind="profile", status="confirmed", **facts):
    return {"id": cid, "key": f"{kind}:{value}", "kind": kind, "value": value, "label": value, "status": status,
            "url": value if kind in ("profile", "page") else None, "grade": "probable", "facts": facts,
            "found_from": [{"kind": "name", "value": "Jane Doe"}]}  # fmt: skip


def data(*cands, known=KNOWN):
    return {"known": known, "candidates": {c["id"]: c for c in cands}}


# ---------------------------------------------------------------- the rules
def test_a_finding_cannot_vouch_for_itself():
    gh = cand("c1", "https://github.com/jdoe", display_name="Jane Doe", location="Leeds")
    r = X.challenge(gh, data(gh))
    # Confirmed, it is among the known profiles. Scored without it, it rests on the name and the town.
    assert not any("links to" in x for x in r["rests_on"]) and r["basis"] == "independent"
    assert r["verdict"] == "holds_up" and r["against"] == [] and r["score_without_it"] > 0


def test_a_name_alone_is_a_weak_basis():
    gh = cand("c1", "https://github.com/jdoe", display_name="Jane Doe")
    r = X.challenge(gh, data(gh))
    assert r["basis"] == "name" and r["verdict"] == "weak_basis"
    assert r["weak"] == ["It rests on the name alone, and many people share a name."]
    many = X.challenge(gh, data(gh), {"query": 'site:github.com "Jane Doe"', "count": 7, "examples": []})
    assert "7 other results for the same name on the same site: a name match there means little." in many["weak"]
    bare = cand("c2", "jdoe1984@example.com", kind="email", status="open", guessed=True)
    r = X.challenge(bare, data(bare))
    assert r["basis"] == "none" and any("guessing" in w for w in r["weak"])


def test_what_contradicts_it():
    gh = cand("c1", "https://github.com/jdoe", display_name="Jane Doe", location="Leeds", born="1984")
    tw = cand("c2", "https://x.com/janedoe", status="open", display_name="Jane Doe", location="Bristol, UK",
              born="1991", created_at="2004-05-01", timezone={"usual_offset": "-05:00"})  # fmt: skip
    r = X.challenge(tw, data(gh, tw, known={**KNOWN, "utc_offset": "+00:00"}))
    assert r["verdict"] == "contradicted"
    checks = {a["check"]: a["detail"] for a in r["against"]}
    assert checks["town"] == "gives Bristol; https://github.com/jdoe (confirmed) gives Leeds"
    assert checks["year of birth"].startswith("gives 1991")
    assert checks["impossible date"].startswith("the account is dated 01/05/2004, before x.com opened in 2006")
    assert any("not 1984" in a["detail"] for a in r["against"])  # against the known year of birth too
    assert "different places" in " ".join(a["detail"] for a in r["against"])  # and the known town
    young = cand("c3", "https://instagram.com/jd", status="open", display_name="Jane Doe", created_at="1994-01-01")
    r = X.challenge(young, data(young, known={**KNOWN, "birth_year": 1984}))
    assert (
        any(a["check"] == "age" for a in r["against"])
        and "account date against the known year of birth" in r["checked"]
    )


def test_the_same_reasons_judged_not_enough_before():
    gh = cand("c1", "https://github.com/jdoe", status="open", display_name="Jane Doe")
    other = {**cand("c9", "https://gitlab.com/jdoe", status="rejected"), "agree": ["the same name (Jane Doe)"]}
    r = X.challenge(gh, data(gh, other))
    assert any("judged not enough for https://gitlab.com/jdoe" in w for w in r["weak"])


def test_the_note_and_the_namesake_search():
    gh = cand("c1", "https://github.com/jdoe", display_name="Jane Doe")
    assert X.namesake_query(gh, KNOWN) == 'site:github.com "Jane Doe"'
    assert X.namesake_query(cand("e", "a@b.org", kind="email"), KNOWN) is None
    found = X.namesakes('site:github.com "Jane Doe"', [{"url": "https://github.com/jdoe/"},
                                                       {"url": "https://github.com/janedoe", "title": "Jane Doe"}], gh)  # fmt: skip
    assert found["count"] == 1 and found["examples"][0]["url"] == "https://github.com/janedoe"
    title, body = X.as_note(X.challenge(gh, data(gh)), "Jane Doe", date(2026, 12, 7))
    assert title == "Challenge: https://github.com/jdoe as Jane Doe's: Weak basis"
    assert "Checked on 07/12/2026" in body and "Tests that would settle it:" in body


# ---------------------------------------------------------------- from a case
def test_challenging_a_finding_from_a_case(make_client, monkeypatch):
    c = make_client(monitors_enabled="false", allow_private_targets="true")
    case_id = c.post(
        "/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17", "confirmed": True}
    ).json()["id"]
    sid = create(c, case_id).json()["id"]
    findings = [cand("c1", "https://janedoe.dev/about", display_name="Jane Doe", location="Leeds"),
                cand("c2", "https://github.com/jd84", status="open", display_name="Jane Doe", location="Bristol")]  # fmt: skip

    def plant(row, d):
        d["candidates"].update({x["id"]: x for x in findings})

    c.portal.call(c.app.state.subjects.change, sid, plant)
    path = f"/api/cases/{case_id}/subjects/{sid}/candidates"
    r = c.post(f"{path}/c2/challenge", json={})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["verdict"] == "contradicted" and out["item_id"]
    stored = next(x for x in c.get(f"/api/cases/{case_id}/subjects/{sid}").json()["candidates"] if x["id"] == "c2")
    assert stored["challenge"]["verdict"] == "contradicted" and stored["challenge"]["item_id"] == out["item_id"]
    note = next(i for i in c.get(f"/api/cases/{case_id}").json()["items"] if i["id"] == out["item_id"])
    assert note["title"] == "Challenge: https://github.com/jd84 as Jane Doe's: Contradicted"
    assert note["data"]["challenge"]["subject"] == sid
    assert c.post(f"{path}/nope/challenge", json={}).status_code == 404
    assert c.post(f"{path}/c2/challenge", json={"namesakes": True, "save": False}).status_code == 409  # no key
    # namesakes: one web search on the account's site
    engines = Engines()
    try:
        for provider in ("web_search", "serper", "serpapi"):
            monkeypatch.setitem(connectors.BASES, provider, f"{engines.url}/{provider.replace('web_search', 'brave')}")
        set_key(monkeypatch, "web_search_api_key", "b-123456")
        r = c.post(f"{path}/c2/challenge", json={"namesakes": True, "save": False})
        assert r.status_code == 200, r.text
        assert r.json()["namesakes"]["query"] == 'site:github.com "Jane Doe"' and "item_id" not in r.json()
        assert engines.seen[-1][1]["q"] == 'site:github.com "Jane Doe"'
    finally:
        engines.shutdown()
    assert "subject.challenge" in [e["action"] for e in c.get("/api/audit?limit=20").json()]


# ---------------------------------------------------------------- 1.175.0: records found from leads
def _lead(org, year, *, supported=True, initials=False, source="OpenAlex"):
    return {"supported": supported, "initials": initials, "detail": "…",
            "dated": [{"org": org, "year": str(year), "source": source, "url": "https://openalex.org/W1"}]}  # fmt: skip


def test_a_record_from_a_lead_against_the_profiles_dated_positions():
    li = cand("c1", "https://www.linkedin.com/in/janedoe", display_name="Jane Doe", location="Leeds",
              positions=["Designer at Northline (2015 to present)", "Assistant at Southgate Studio, 2010\u20132014"])  # fmt: skip
    gh = cand("c2", "https://github.com/jdoe", display_name="Jane Doe", location="Leeds")
    assert X._spans(li)[1] == ("Southgate Studio", 2010, 2014) and X._spans(li)[0][1:] == (2015, date.today().year)
    d = data(li, gh)
    d["leads"] = {"results": {"c1:a": _lead("Northline", 2019), "c1:b": _lead("Southgate Studio Ltd", 2012),
                              "c2:c": _lead("University of Hull", 2017, initials=True),
                              "c1:d": _lead("Elsewhere", 2018, supported=False)}}  # fmt: skip
    r = X.challenge(li, d)
    assert r["verdict"] == "contradicted" and [a["check"] for a in r["against"]] == ["where they were"]
    detail = r["against"][0]["detail"]
    assert (
        "a lead from https://github.com/jdoe found OpenAlex placing them at University of Hull in 2017 (initials only)"
        in detail
    )
    assert "the profile says Northline (2015 to" in detail
    assert any("dated positions against 3 dated records" in c for c in r["checked"])
    # no dated positions: nothing to compare, and nothing said
    plain = cand("c1", "https://www.linkedin.com/in/janedoe", display_name="Jane Doe", location="Leeds")
    assert not any("dated positions" in c for c in X.challenge(plain, d)["checked"])


def test_work_from_before_they_could_have_written_it_is_a_namesakes():
    li = cand("c1", "https://www.linkedin.com/in/janedoe", display_name="Jane Doe", location="Leeds")
    d = data(li)
    d["leads"] = {"results": {"c1:a": _lead("Northline", 1992), "c1:b": _lead("Northline", 2012)}}
    r = X.challenge(li, d)
    assert [a["check"] for a in r["against"]] == ["record too early"]
    assert "in 1992, when someone born in 1984 was about 8" in r["against"][0]["detail"]
