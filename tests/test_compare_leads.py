"""Comparing leads from profiles with the person search, on consented cases, recorded and replayed. (1.172.0)"""

from __future__ import annotations

import asyncio
import json

import pytest

from argus.intel import compare as C
from argus.intel import leads as L
from tests.test_leads import CROSSREF, DOI, FESTIVAL, ORG_ONLY, profile

CASES = {"cases": [{"case_id": "case_1", "subject_id": "subj_1", "label": "Volunteer A",
                    "consent": "Signed consent form, 2026-11-30, for method testing",
                    "truth": {"theirs": ["https://doi.org/" + DOI, "https://harbourfest.example/2023"],
                              "not_theirs": ["https://github.com/janedoe-other"]}}]}  # fmt: skip
LIVE = {
    f"https://api.crossref.org/works/{DOI}": (200, json.dumps(CROSSREF)),
    "https://harbourfest.example/2023": (200, FESTIVAL),
    "https://northline.example/projects": (200, ORG_ONLY),
}
SEARCHES = {'"Harbour Lights" "Northline"': [{"url": "https://harbourfest.example/2023", "title": "Harbour Lights"}]}


def subject_data():
    start = {**profile(bio=f"Paper: https://doi.org/{DOI}. Credits include “Harbour Lights”.", website=None),
             "status": "confirmed", "confirmed_from_known": True}  # given by the analyst  # fmt: skip
    found = {
        "id": "g1",
        "key": "profile:gh",
        "kind": "profile",
        "value": "https://github.com/janedoe-other",
        "url": "https://github.com/janedoe-other",
        "status": "confirmed",
        "label": "github.com/janedoe-other",
        "facts": {},
        "found_from": [],
    }  # the analyst marked it theirs; the truth file says it isn't
    noise = [
        {
            "id": f"n{i}",
            "key": f"profile:n{i}",
            "kind": "profile",
            "value": f"https://site{i}.example/jane",
            "url": f"https://site{i}.example/jane",
            "status": "rejected",
            "facts": {},
            "found_from": [],
        }
        for i in range(5)
    ]
    return {"known": {"names": ["Jane Doe"]}, "candidates": {c["id"]: c for c in [start, found, *noise]}}


def go(cassette, live=True):
    calls = []

    async def fetch(url, headers, body=None):
        calls.append(url)
        return LIVE.get(url, (404, ""))

    async def search(q):
        calls.append(q)
        return SEARCHES.get(q, [])

    async def load(case):
        return subject_data(), ["Jane Doe"], 60  # the person search made 60 requests

    report = asyncio.run(C.run(C.load_cases(json.dumps(CASES)), load, cassette, fetch if live else None,
                               search if live else None, budget=10, at="2026-12-09T12:00:00"))  # fmt: skip
    return report, calls


def test_a_case_needs_a_consent_note():
    with pytest.raises(C.CompareError, match="consent"):
        C.load_cases(json.dumps({"cases": [{"case_id": "c", "subject_id": "s", "consent": "yes"}]}))
    with pytest.raises(C.CompareError, match="cases"):
        C.load_cases("{}")


def test_both_methods_measured_on_the_same_case_then_replayed():
    tape = C.Cassette()
    report, calls = go(tape)
    case = report["cases"][0]
    s, lead = case["search"], case["leads"]
    # the search: 6 findings for the analyst to sort, 1 marked theirs but someone else's, nothing verified
    assert (s["findings"], s["wrong_person"], s["verified"], s["requests"], s["requests_per_verified"]) == (
        6,
        1,
        0,
        60,
        None,
    )
    # leads: the publication first (cheapest), then the title; both credit her, independently. Funding at her
    # employer is looked up last, and found nothing
    assert [f["kind"] for f in case["followed"]] == ["doi", "work", "grant"]
    assert (lead["findings"], lead["independent"], lead["verified"], lead["wrong_person"]) == (2, 2, 2, 0)
    # Crossref and OpenAlex; OpenAlex, the search and the page; UKRI and NIH
    assert lead["requests"] == 7 and lead["requests_per_verified"] == 3.5 and lead["new_independent"] == 2
    assert report["totals"]["leads"]["new_independent_per_case"] == 2.0
    md = C.as_markdown(report)
    assert (
        "| Volunteer A | search | 6 | 0 | 0 | 1 | 5 | 60 | - |" in md
        and "| | leads | 2 | 2 | 2 | 0 | 0 | 7 | 3.5 |" in md
    )
    # replayed: the same pages, no live request
    replay = C.Cassette(json.loads(tape.dump()), replay=True)
    again, calls = go(replay, live=False)
    assert calls == [] and again["cases"][0]["leads"] == lead and again["missing"] == 0


def test_recorded_without_a_search_key_replays_without_one():
    tape = C.Cassette()
    data = subject_data()
    asyncio.run(
        C.leads_pass(data, ["Jane Doe"], tape.fetch(lambda u, h, b=None: _live(u)), tape.search(None), budget=10)
    )
    replay = C.Cassette(json.loads(tape.dump()), replay=True)
    found = asyncio.run(C.leads_pass(data, ["Jane Doe"], replay.fetch(None), replay.search(None), budget=10))
    assert [f["kind"] for f in found] == ["doi", "work", "grant"] and replay.missing == 0
    assert found[1]["outcome"] == "unreadable" and "OpenAlex" in found[1]["detail"]  # not a publication; no search


async def _live(url):
    return LIVE.get(url, (404, ""))


async def _search(query):
    return SEARCHES.get(query, [])


def test_the_budget_stops_the_leads_pass_and_missing_answers_are_counted():
    data = subject_data()
    tape = C.Cassette(replay=True)
    found = asyncio.run(C.leads_pass(data, ["Jane Doe"], tape.fetch(None), tape.search(None), budget=1))
    assert len(found) == 1 and found[0]["kind"] == "doi" and tape.missing == 1
    assert L.clues(data["candidates"]["p1"])  # the profile had more clues than the budget allowed


def test_compare_leads_from_the_command_line(make_client, tmp_path, monkeypatch):
    from argus.cli import console

    c = make_client(monitors_enabled="false")
    case_id = c.post("/api/cases", json={"title": "Method test", "purpose": "Consented test of search methods",
                                         "confirmed": True}).json()["id"]  # fmt: skip
    sid = c.post(f"/api/cases/{case_id}/subjects", json={"name": "Jane Doe", "confirmed": True,
                                                         "known": {"names": ["Jane Doe"]}}).json()["id"]  # fmt: skip
    c.portal.call(c.app.state.subjects.change, sid, lambda row, d: d["candidates"].update(subject_data()["candidates"]))
    cases = tmp_path / "cases.json"
    cases.write_text(json.dumps({"cases": [{**CASES["cases"][0], "case_id": case_id, "subject_id": sid}]}))
    tape = tmp_path / "tape.json"
    recorded = C.Cassette()
    asyncio.run(C.leads_pass(subject_data(), ["Jane Doe"], recorded.fetch(lambda u, h, b=None: _live(u)),
                             recorded.search(lambda q: _search(q)), budget=10))  # fmt: skip
    tape.write_text(recorded.dump())
    monkeypatch.setenv("ARGUS_DATABASE_URL", c.app.state.settings.database_url)
    from argus.core.settings import get_settings

    get_settings.cache_clear()
    out = tmp_path / "report.md"
    try:
        code = console.compare_leads_cli(str(cases), str(tape), replay=True, budget=10, out=str(out))
    finally:
        get_settings.cache_clear()
    assert code == 0
    report = json.loads(out.with_suffix(".json").read_text())
    assert report["cases"][0]["leads"]["verified"] == 2 and report["missing"] == 0
    assert "Leads from profiles vs the person search" in out.read_text()
