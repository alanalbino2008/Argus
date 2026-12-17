"""Scoring quality (1.225.0): precision of "likely", calibration error and Brier score, and the release gate."""

from __future__ import annotations

import json

import pytest

from argus.cli import console as cli
from argus.intel import scoring
from argus.intel import scoring_quality as Q
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures
from tests.test_subjects import Scans, create, run, wait


def test_release_gate_scoring_v2_meets_its_targets_on_the_simulated_set():
    """A release can't make "likely" less precise or scores less calibrated (the plan's targets)."""
    report = Q.report(Q.simulate(20_000, seed=7))
    v1, v2 = report["v1"], report["v2"]
    assert report["misses"] == [], report["misses"]
    assert v2["likely"]["precision"] >= 0.95 and v2["calibration_error"] <= 0.05
    assert v2["brier"] < v1["brier"] and v2["calibration_error"] < v1["calibration_error"]
    assert v2["likely"]["count"] > 1000  # "likely" still finds people: the gate isn't met by calling nobody likely
    assert v2["likely"]["threshold"] == scoring.LIKELY / 100 == 0.85


def test_measures_on_a_small_known_set():
    pairs = [(0.9, 1), (0.9, 1), (0.9, 0), (0.1, 0), (0.1, 0)]
    m = Q.measure(pairs, likely=0.85)
    assert m["likely"] == {"threshold": 0.85, "count": 3, "precision": 0.6667, "recall": 1.0}
    # band 0.9: predicted 0.9, observed 2/3; band 0.1: predicted 0.1, observed 0
    assert m["calibration_error"] == round((3 * abs(0.9 - 2 / 3) + 2 * 0.1) / 5, 4)
    assert m["brier"] == round((0.01 + 0.01 + 0.81 + 0.01 + 0.01) / 5, 4)
    assert Q.misses(m) == ["precision of likely 66.7% is under 95%", "calibration error 18.0% is over 5%"]
    assert Q.measure([], likely=0.85)["likely"]["precision"] is None


def test_examples_hold_kinds_not_values_and_skip_what_was_never_judged():
    data = {"candidates": {
        "a": {"status": "confirmed", "grade": "strong", "kind": "account",
              "agree": ["shows a known email address (jane@example.org)", "the same name (Jane Doe)"], "conflict": []},
        "b": {"status": "rejected", "grade": "possible", "kind": "account", "agree": ["the same place (Leeds)"],
              "conflict": ["born in 1990, not 1984"]},
        "c": {"status": "confirmed", "confirmed_from_known": True, "agree": ["the same name"], "conflict": []},
        "d": {"status": "open", "agree": ["the same name"], "conflict": []},
    }}  # fmt: skip
    examples = Q.examples_from_subject(data)
    assert [e["label"] for e in examples] == [1, 0]
    text = json.dumps(examples)
    assert "jane" not in text and "Leeds" not in text and "1990" not in text
    assert {i["kind"] for i in examples[0]["evidence"]} == {"email", "name"}
    assert {i["kind"] for i in examples[1]["evidence"]} == {"town", "birth_conflict"}
    assert Q.load(Q.labelled_export(examples)) == examples


@pytest.mark.parametrize("bad", [{"label": 2, "evidence": []}, {"label": 1, "evidence": [{"kind": "nope"}]},
                                 {"label": 1, "evidence": [{"kind": "email", "ratio": -1}]}, "x"])  # fmt: skip
def test_a_bad_file_is_refused_clearly(bad):
    with pytest.raises(ValueError, match="example 0"):
        Q.load([bad])


def test_check_from_the_command_line(tmp_path, capsys):
    assert cli.scoring_check_cli("simulated", min_precision=None, max_calibration_error=None) == 0
    path = tmp_path / "labelled.json"
    # Ten candidates with a name in common that weren't the person, and none that were: called likely, all wrong.
    path.write_text(json.dumps({"examples": [{"grade": "verified", "label": 0, "evidence": [
        {"kind": "email", "against": False}]} for _ in range(10)]}))  # fmt: skip
    assert cli.scoring_check_cli(str(path), min_precision=None, max_calibration_error=None) == 1
    assert "v2 misses: precision of likely 0.0%" in capsys.readouterr().out
    path.write_text("{}")
    assert cli.scoring_check_cli(str(path), min_precision=None, max_calibration_error=None) == 2


def _decide(c, case_id, sid, restricted=False):
    """Run the stand-in person search and confirm one candidate and reject another."""
    assert run(c, case_id, sid).status_code == 202
    cands = [x for x in wait(c, case_id, sid)["candidates"] if x["status"] == "open"]
    ok = next(x for x in cands if x["agree"])
    no = next(x for x in cands if x["id"] != ok["id"])
    base = f"/api/cases/{case_id}/subjects/{sid}/candidates"
    assert c.post(f"{base}/{ok['id']}/confirm", json={}).status_code == 200
    assert c.post(f"{base}/{no['id']}/reject", json={}).status_code == 200


def test_a_workspace_measures_its_own_decisions(make_client):
    c = make_client(monitors_enabled="false")
    c.app.state.playbook_scan = Scans()
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17",
                                         "confirmed": True}).json()["id"]  # fmt: skip
    _decide(c, case_id, create(c, case_id).json()["id"])
    hidden = c.post("/api/cases", json={"title": "Source", "purpose": "Insider report R-18", "confirmed": True,
                                        "restricted": True}).json()["id"]  # fmt: skip
    _decide(c, hidden, create(c, hidden).json()["id"])

    r = c.get("/api/v2/scoring/quality")
    assert r.status_code == 200, r.text
    q = r.json()
    assert q["scoring"] == "v1" and q["searches"] == 1  # the restricted case's search is left out
    assert q["examples"] == 2 and q["enough"] is False and q["v2"]["likely"]["threshold"] == 0.85
    labelled = c.get("/api/v2/scoring/labelled").json()
    assert labelled["format"] == "argus-scoring-labelled/1" and sorted(e["label"] for e in labelled["examples"]) == [
        0,
        1,
    ]
    text = json.dumps(labelled)
    assert "jdoe" not in text.lower() and "jane" not in text.lower()
    assert c.get("/api/v2").json()["resources"]["scoring"] == "/api/v2/scoring/quality"


def test_the_owner_sees_numbers_from_every_workspace(console, clock):  # noqa: F811
    client = console
    secret, _ = set_up(client, clock)
    sign_in(client, clock, secret)
    r = client.get("/api/owner/console/scoring")
    assert r.status_code == 200, r.text
    q = r.json()
    assert q["examples"] == 0 and q["enough"] is False and "bands" not in q["v2"]
    assert q["targets"] == {"precision": 0.95, "calibration_error": 0.05}
