"""1.200.0: an old record counts for less: its town, employer and phone describe the person as they were."""

from __future__ import annotations

import pytest

from argus.intel import subjects as S
from tests.test_record_corroboration import FEC, by_register, person, records

KNOWN = {"names": ["Jane Doe"], "city": "Akron", "employer": "Acme Logistics"}


@pytest.fixture(autouse=True)
def in_2026(monkeypatch):
    monkeypatch.setattr(S, "_this_year", lambda: 2026)


def scored(date: str) -> dict:
    cands = records(person(donations=[{**FEC, "date": date}] if date else [FEC]))
    return S.score(by_register(cands, "US political"), KNOWN)


def test_the_older_the_record_the_less_it_counts():
    recent, ten, twenty, undated = scored("2023-05-01"), scored("2016-03-02"), scored("2004-11-30"), scored("")
    assert recent["agree"] == ten["agree"] == twenty["agree"] == undated["agree"]  # the same agreements ...
    assert recent["score"] == undated["score"] == ten["score"] + 10 == twenty["score"] + 20  # ... worth less
    assert recent["caveats"] == undated["caveats"] == []
    assert ten["caveats"] == ["from 2016 (10 years ago): the town, employer and phone may have changed since"]
    assert twenty["caveats"] == ["from 2004 (22 years ago): the town, employer and phone may have changed since"]
    assert twenty["conflict"] == [] and twenty["verdict"] != "unlikely"  # people move: age is never a conflict


def test_dates_that_say_nothing_are_ignored():
    for date in ("2031-01-01", "1850", "unknown", "c. 2010"):
        assert S.record_age({"date": date}) is None
    assert S.record_age({"date": "2009"}) == (2009, 17)
    assert S.record_age({"date": "2017-12-31"}) is None  # 9 years: not yet old


def test_accounts_are_not_aged_and_corroboration_says_how_old_the_other_record_is():
    profile = {"kind": "profile", "value": "https://example.org/jane", "grade": "probable",
               "facts": {"display_name": "Jane Doe", "date": "2001-01-01"}}  # fmt: skip
    assert S.score(profile, KNOWN)["caveats"] == []
    faa = {
        "register": "US aircraft register (FAA)",
        "about": "N1",
        "town": "Akron",
        "state": "OH",
        "url": "https://f/1",
    }
    cands = records(person(aircraft=[faa], donations=[{**FEC, "date": "2008-04-01"}]))
    reasons = S.record_reasons(cands)
    assert reasons[by_register(cands, "US aircraft")["id"]] == [
        "another register gives the same town (Akron, OH: US political donations (FEC), 2008)"
    ]
