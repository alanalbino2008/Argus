"""Analysis of competing hypotheses (1.237.0): ranking by inconsistency, diagnosticity, what the leader rests on."""

from __future__ import annotations

import pytest

from argus.intel import ach

M = {
    "hypotheses": [
        {"id": "h1", "text": "Mara controls the firm"},
        {"id": "h2", "text": "Jon controls it"},
        {"id": "h3", "text": "A trust controls it"},
    ],
    "evidence": [
        {"id": "e1", "text": "Mara signs the accounts", "credibility": "high", "relevance": "high"},
        {"id": "e2", "text": "Jon's address is the registered office", "credibility": "medium", "relevance": "low"},
        {"id": "e3", "text": "The firm exists", "credibility": "high", "relevance": "high"},
        {"id": "e4", "text": "A tip says a trust pays the bills", "credibility": "low", "relevance": "medium"},
    ],
    "ratings": {
        "e1:h1": "CC",
        "e1:h2": "I",
        "e1:h3": "I",
        "e2:h1": "N",
        "e2:h2": "C",
        "e2:h3": "N",
        "e3:h1": "C",
        "e3:h2": "C",
        "e3:h3": "C",
        "e4:h1": "I",
        "e4:h2": "I",
        "e4:h3": "C",
    },
}


def test_answers_are_ranked_by_weighted_inconsistency():
    ranked = ach.ranking(M)
    assert [s.hypothesis for s in ranked] == ["h1", "h3", "h2"]
    by = {s.hypothesis: s for s in ranked}
    assert by["h1"].inconsistency == pytest.approx(0.4 * 0.7)  # e4 only: a low-credibility tip
    assert by["h2"].inconsistency == pytest.approx(1.0 + 0.28)  # e1 (high, high) and e4
    assert by["h2"].support == pytest.approx(0.7 * 0.4 + 1.0)  # support never ranks
    assert ach.leaders(ranked) == ["h1"]


def test_diagnostic_evidence_and_what_the_leader_rests_on():
    out = ach.analyse(M)
    assert out["leading"] == ["h1"]
    assert out["diagnostic"] == {"e1": True, "e2": True, "e3": False, "e4": True}  # "the firm exists" separates nothing
    assert out["rests_on"] == ["e1"]  # without "Mara signs the accounts", the trust answer would lead
    assert out["unrated"] == 0


def test_rests_on_names_the_evidence_whose_removal_changes_the_leader():
    m = {"hypotheses": [{"id": "a", "text": "A"}, {"id": "b", "text": "B"}],
         "evidence": [{"id": "x", "text": "X"}, {"id": "y", "text": "Y"}],
         "ratings": {"x:b": "II", "y:a": "I"}}  # fmt: skip
    out = ach.analyse(m)
    assert out["leading"] == ["a"] and out["rests_on"] == ["x"]  # without x, b leads
    assert out["unrated"] == 2


def test_ties_unrated_and_empty_matrices():
    tie = {"hypotheses": [{"id": "a", "text": "A"}, {"id": "b", "text": "B"}], "evidence": [{"id": "x", "text": "X"}],
           "ratings": {"x:a": "C", "x:b": "C"}}  # fmt: skip
    out = ach.analyse(tie)
    assert out["leading"] == ["a", "b"] and out["rests_on"] == [] and out["diagnostic"] == {"x": False}
    blank = {**tie, "ratings": {}}
    assert ach.analyse(blank)["leading"] == []  # nothing rated: no leader
    assert ach.analyse({})["ranking"] == []


def test_clean_keeps_known_fields_and_drops_stray_ratings():
    dirty = {"hypotheses": [{"id": "h1", "text": "  one  answer "}, {"id": "h1", "text": "dupe"}, {"id": "", "text": "x"}],
             "evidence": [{"id": "e1", "text": "a fact", "credibility": "absolute", "ref": {"type": "item", "id": "i1"},
                           "extra": "dropped"}, {"id": "e2", "text": "   "}],
             "ratings": {"e1:h1": "I", "e1:h9": "C", "e9:h1": "C", "e1:h1x": "C", "bad": "C"}}  # fmt: skip
    out = ach.clean(dirty)
    assert out["hypotheses"] == [{"id": "h1", "text": "one answer"}]
    assert out["evidence"] == [{"id": "e1", "text": "a fact", "credibility": "medium", "relevance": "medium",
                                "ref": {"type": "item", "id": "i1"}}]  # fmt: skip
    assert out["ratings"] == {"e1:h1": "I"}
    with pytest.raises(ValueError, match="at most 12 answers"):
        ach.clean({"hypotheses": [{"id": f"h{n}", "text": "x"} for n in range(13)]})
