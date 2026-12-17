"""Scoring v2 (1.223.0): each kind of evidence weighed by how strongly it points to one owner, and explained."""

from __future__ import annotations

import pytest

from argus.core.settings import get_settings
from argus.intel import scoring
from argus.intel import subjects as S
from tests.test_subjects import KNOWN, PHOTO_HASH, Scans, create, graph_for, run, wait

# Every reason sentence v1 writes, as written (the parts in brackets vary), and the kind v2 reads it as.
SENTENCES = {
    "shows a known email address (jane@example.org)": "email",
    "the same public email address": "email",
    "shows a known phone number (+447700900123)": "phone",
    "the other profile links to this one": "link",
    "this profile links to the other one": "link",
    "shares one links to the other with a confirmed account (GitHub jdoe)": "link",
    "shares the same analytics ID on their websites (UA-1234) with a confirmed account (x)": "analytics",
    "the same profile photo": "picture",
    "the same profile photo, flipped": "picture",
    "shares the same profile picture with a confirmed account (x)": "picture",
    "uses the same picture (reverse image search)": "picture",
    "another register gives the same phone number (07700900123: NPI, 2019)": "register_phone",
    "a confirmed record gives the same employer (Acme: Companies House)": "register_employer",
    "another register gives the same town (Akron, OH: FEC, 2004)": "register_town",
    "reuses a breached password with a known account (jdoe)": "breach_password",
    "born about the same year (1984)": "birth_year",
    "names the known employer (Acme Logistics)": "employer",
    "names a known past employer (Initech)": "past_employer",
    "names a known school (Leeds Beckett)": "school",
    "showed the same name in an archived copy (Jane Doe)": "name_history",
    "the same name (Jane Doe)": "name",
    "mentions the known town (Leeds)": "town",
    "the same place (Leeds)": "town",
    "posts at the same hours of the day as the confirmed accounts (91% alike)": "hours",
    "works in the same time zone (UTC+01:00)": "time_zone",
    "both link to janedoe.dev": "shared_site",
    "similar bios (data, leeds, logistics, rust)": "bio",
}
AGAINST = {
    "born in 1951, not 1984": "birth_conflict",
    "different names (Jane Doe / John Roe)": "name_conflict",
    "different places (Leeds / Lima)": "place_conflict",
    "works in UTC-05:00, not UTC+01:00": "time_zone_conflict",
    "posts at other hours of the day, about 7 hours from the confirmed accounts (busiest 03:00 UTC, theirs "
    "10:00 UTC)": "hours_conflict",
}


@pytest.fixture
def v2(monkeypatch):
    monkeypatch.setenv("ARGUS_SCORING", "v2")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_every_v1_reason_has_its_own_kind_and_weight():
    for sentence, kind in SENTENCES.items():
        assert scoring.kind_of(sentence) == kind, sentence
        assert scoring.KINDS[kind].ratio > 1
    for sentence, kind in AGAINST.items():
        assert scoring.kind_of(sentence, against=True) == kind, sentence
        assert scoring.KINDS[kind].ratio < 1
    assert scoring.kind_of("something new") == "other" and scoring.kind_of("x", against=True) == "other_conflict"
    # The strongest evidence first: an address the person gave outweighs a town by far.
    ratio = {k: scoring.KINDS[k].ratio for k in ("email", "phone", "link", "picture", "birth_year", "name", "town")}
    assert ratio["email"] > ratio["link"] > ratio["picture"] > ratio["birth_year"] > ratio["name"] > ratio["town"]


def test_weights_counts_once_and_explains():
    bare = scoring.evaluate([], [], grade="probable")
    assert bare["score"] == 25 and bare["verdict"] == "weak"  # no evidence: v1's base points for the grade
    assert {g: scoring.evaluate([], [], grade=g)["score"] for g in S.GRADE_POINTS} == S.GRADE_POINTS

    email = scoring.evaluate(["shows a known email address (jane@example.org)"], [], grade="probable")
    town = scoring.evaluate(["mentions the known town (Leeds)"], [], grade="probable")
    assert email["verdict"] == "likely" and email["score"] == 99  # never 100: an analyst decides
    assert town["verdict"] == "possible" and town["score"] == 45  # v1 gave both the same 20 points

    rare = scoring.evaluate(["the same name (Zebulon Quarrington)"], [], grade="probable")
    common = scoring.evaluate(["the same name (John Smith)"], [], grade="probable")
    assert rare["score"] > common["score"] and rare["verdict"] == "possible" and common["verdict"] == "weak"

    # The same name on the profile and in its archived copy says one thing: it counts once.
    twice = scoring.evaluate(["the same name (Zebulon Quarrington)",
                              "showed the same name in an archived copy (Zebulon Quarrington)"], [], grade="probable")  # fmt: skip
    assert twice["score"] == rare["score"]
    assert twice["explain"]["counted_once"] == ["showed the same name in an archived copy (Zebulon Quarrington)"]

    against = scoring.evaluate(["the same name (Zebulon Quarrington)"], ["born in 1951, not 1984"], grade="probable")
    assert against["verdict"] == "unlikely"
    drivers = against["explain"]["drivers"]
    assert drivers[0]["kind"] == "birth_conflict" and drivers[0]["against"] and drivers[0]["strength"] == "strong"
    assert drivers[1] == {"reason": "the same name (Zebulon Quarrington)", "kind": "name", "label": "the same name",
                          "factor": 4.0, "strength": "moderate", "against": False}  # fmt: skip
    assert against["score"] >= 1


def test_old_records_count_their_town_employer_and_phone_for_less():
    reasons = ["the same name (Zebulon Quarrington)", "names the known employer (Acme Logistics)"]
    new, ten, twenty = (scoring.evaluate(reasons, [], grade="probable", record_years=y) for y in (None, 12, 25))
    assert new["score"] > ten["score"] > twenty["score"]
    assert ten["explain"]["record_weight"] == 0.5 and twenty["explain"]["record_weight"] == 0.25
    employer = next(d for d in twenty["explain"]["drivers"] if d["kind"] == "employer")
    assert employer["factor"] == pytest.approx(5**0.25, abs=0.01)
    name = next(d for d in twenty["explain"]["drivers"] if d["kind"] == "name")
    assert name["factor"] == 4.0  # a name doesn't age


def test_what_would_change_the_verdict_smallest_step_first():
    rare = scoring.evaluate(["the same name (Zebulon Quarrington)"], [], grade="probable")
    flips = rare["explain"]["flips"]
    assert flips and all(f["verdict"] == "likely" and f["score"] >= scoring.LIKELY for f in flips)
    ratios = [scoring.KINDS[f["kind"]].ratio for f in flips]
    assert ratios == sorted(ratios)  # the most within reach first, not "find their email address"
    assert "name" not in {f["kind"] for f in flips}

    likely = scoring.evaluate(["the same name (Zebulon Quarrington)", "mentions the known town (Leeds)",
                               "names the known employer (Acme Logistics)"], [], grade="probable")  # fmt: skip
    assert likely["verdict"] == "likely"
    drops = likely["explain"]["flips"]
    assert drops and all(f["score"] < scoring.LIKELY for f in drops)
    # Never "a different place" for a candidate that has the same town, nor a different name for the same name.
    assert not {"place_conflict", "name_conflict"} & {f["kind"] for f in drops}
    contradicted = scoring.evaluate(["the same name (Zebulon Quarrington)"], ["born in 1951, not 1984"],
                                    grade="probable")  # fmt: skip
    assert "birth_year" not in {f["kind"] for f in contradicted["explain"]["flips"]}


def test_the_person_search_scores_with_v2_when_switched_on(v2):
    known = S.clean_known({**KNOWN, "photo_hash": PHOTO_HASH})
    by_url = {c["value"]: c for c in S.from_graph(graph_for("jdoe"), {"kind": "username", "value": "jdoe"}, "inv-1")}
    for cand in by_url.values():
        cand.update(S.score(cand, known))
    github = by_url["https://github.com/jdoe"]
    assert github["verdict"] == "likely" and github["explain"]["version"] == 2
    assert 0 < github["probability"] < 1 and github["score"] == round(github["probability"] * 100)
    assert {d["kind"] for d in github["explain"]["drivers"]} >= {"picture", "name"}
    reddit = by_url["https://reddit.com/user/jdoe"]
    assert reddit["verdict"] == "unlikely" and reddit["explain"]["drivers"][0]["against"]


def test_a_breached_password_reason_survives_rescoring():
    cands = {"c1": {"id": "c1", "kind": "username", "value": "jd84", "key": "username:jd84", "status": "open",
                    "grade": "probable", "facts": {}, "breach_reuse": ["jdoe"]}}  # fmt: skip
    S.rescore(cands, S.clean_known(KNOWN))
    assert "reuses a breached password with a known account (jdoe)" in cands["c1"]["agree"]
    assert cands["c1"]["score"] > S.GRADE_POINTS["probable"]  # before 1.223.0 it was dropped as soon as it was added


def test_switching_scoring_rescores_saved_people_when_shown(make_client, monkeypatch):
    c = make_client(monitors_enabled="false")
    c.app.state.playbook_scan = Scans()
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17",
                                         "confirmed": True}).json()["id"]  # fmt: skip
    sid = create(c, case_id).json()["id"]
    assert run(c, case_id, sid).status_code == 202
    before = {x["value"]: x for x in wait(c, case_id, sid)["candidates"]}
    assert all("explain" not in x for x in before.values())

    monkeypatch.setenv("ARGUS_SCORING", "v2")
    get_settings.cache_clear()
    after = {x["value"]: x for x in c.get(f"/api/cases/{case_id}/subjects/{sid}").json()["candidates"]}
    opened = [x for x in after.values() if x["status"] == "open"]
    assert opened and all(x["explain"]["version"] == 2 for x in opened)
    listed = c.get(f"/api/cases/{case_id}/subjects").json()[0]
    assert listed["likely"] == sum(1 for x in opened if x["verdict"] == "likely")

    monkeypatch.setenv("ARGUS_SCORING", "v1")
    get_settings.cache_clear()
    back = c.get(f"/api/cases/{case_id}/subjects/{sid}").json()["candidates"]
    assert all("explain" not in x and "probability" not in x for x in back)
    assert {x["value"]: x["score"] for x in back} == {v: x["score"] for v, x in before.items()}
