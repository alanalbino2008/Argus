"""Per-workspace calibration of scoring v2 (1.226.0): fitted from a workspace's own decisions, within limits."""

from __future__ import annotations

import random

import pytest
from sqlalchemy import select

from argus.core.settings import get_settings
from argus.intel import calibration as C
from argus.intel import scoring
from argus.intel import scoring_quality as Q
from argus.storage.db import ScoringCalibrationRow, SubjectRow
from tests.test_subjects import create


@pytest.fixture(autouse=True)
def _clean_cache():
    C._CACHE.clear()
    yield
    C._CACHE.clear()


def _towns_say_nothing(n: int, seed: int) -> list[dict]:
    """A workspace where a shared town is as common for other people as for the person (it says nothing here)."""
    rng = random.Random(seed)
    out = []
    for e in Q.simulate(n, seed):
        e = {**e, "evidence": [i for i in e["evidence"] if i["kind"] != "town"]}
        if rng.random() < 0.35:
            e["evidence"].append({"kind": "town", "against": False})
        out.append(e)
    return out


def test_too_few_decisions_keep_the_defaults():
    result = C.fit(Q.simulate(20, 1))
    assert result["status"] == "defaults" and "30" in result["reason"] and result["weights"] == {}


def test_decisions_that_match_the_defaults_change_little():
    result = C.fit(Q.simulate(3000, 5))
    assert all(0.85 <= w <= 1.15 for w in result["weights"].values()), result["weights"]
    assert abs(result["shift"]) <= 0.15


def test_a_kind_that_says_nothing_here_counts_for_less():
    examples = _towns_say_nothing(3000, 11)
    result = C.fit(examples)
    assert result["status"] == "fitted", result
    assert result["weights"]["town"] <= 0.6  # towards nothing, held at the limit (0.5)
    assert result["cross_validated"]["calibrated"] < result["cross_validated"]["defaults"]
    assert result["after"]["brier"] <= result["before"]["brier"]
    # and on decisions it never saw
    fresh = _towns_say_nothing(3000, 12)
    labels = [e["label"] for e in fresh]
    before = Q.measure([(Q.v2_probability(e), y) for e, y in zip(fresh, labels, strict=True)], 0.85)
    after = Q.measure([(Q.v2_probability(e, result["weights"], result["shift"]), y)
                       for e, y in zip(fresh, labels, strict=True)], 0.85)  # fmt: skip
    assert after["brier"] < before["brier"] and after["calibration_error"] <= 0.05


def test_it_stays_within_its_limits():
    # Everyone with a known email address was someone else, everyone without one was the person: nonsense the
    # calibration may lean towards but never follow past its limits.
    examples = [{"grade": "probable", "evidence": [{"kind": "email", "against": False}], "label": 0}
                for _ in range(200)] + [{"grade": "probable", "evidence": [], "label": 1} for _ in range(200)]  # fmt: skip
    result = C.fit(examples)
    lo, hi = C.WEIGHT_BOUNDS
    assert all(lo <= w <= hi for w in result["weights"].values())
    assert C.SHIFT_BOUNDS[0] <= result["shift"] <= C.SHIFT_BOUNDS[1]


def test_calibration_applies_only_inside_its_block():
    cal = C.as_calibration({"town": 0.5}, -0.5, 100)
    plain = scoring.evaluate(["the same place (Leeds)"], [], grade="probable")
    with scoring.calibrated(cal):
        adjusted = scoring.evaluate(["the same place (Leeds)"], [], grade="probable")
    assert adjusted["probability"] < plain["probability"]
    assert adjusted["explain"]["calibration"] == {"id": cal.id, "decisions": 100}
    assert "calibration" not in scoring.evaluate(["the same place (Leeds)"], [], grade="probable")["explain"]
    assert C.calibration_id({"town": 0.5}, -0.5) == cal.id != C.calibration_id({"town": 0.6}, -0.5)


def _seed_decisions(c, case_id, sid, n_confirmed: int, n_rejected: int):
    """Decided candidates whose only evidence is a shared town, as if analysts had judged them."""
    repo = c.app.state.subjects

    def apply(row, data):
        for i in range(n_confirmed + n_rejected):
            cid = f"cand{i}"
            data["candidates"][cid] = {"id": cid, "kind": "account", "value": f"u{i}", "key": f"account:u{i}",
                                       "grade": "probable", "facts": {}, "agree": ["the same place (Leeds)"],
                                       "conflict": [], "status": "confirmed" if i < n_confirmed else "rejected"}  # fmt: skip
        data["candidates"]["open1"] = {"id": "open1", "kind": "account", "value": "x", "key": "account:x",
                                       "grade": "probable", "facts": {}, "status": "open"}  # fmt: skip

    c.portal.call(lambda: repo.change(sid, apply))


def test_a_workspace_is_calibrated_from_its_own_decisions(make_client, monkeypatch):
    monkeypatch.setenv("ARGUS_SCORING", "v2")
    get_settings.cache_clear()
    c = make_client(monitors_enabled="false", scoring="v2")
    case_id = c.post("/api/cases", json={"title": "Fraud", "purpose": "Romance fraud report R-17",
                                         "confirmed": True}).json()["id"]  # fmt: skip
    sid = create(c, case_id).json()["id"]
    _seed_decisions(c, case_id, sid, n_confirmed=6, n_rejected=54)  # towns were the person 1 time in 10 here

    before = c.get("/api/v2/scoring/calibration").json()
    assert before["status"] == "defaults" and before["in_use"] is False and before["decisions"] == 0
    r = c.post("/api/v2/scoring/calibration/fit")
    assert r.status_code == 200, r.text
    fitted = r.json()
    assert fitted["status"] == "fitted" and fitted["in_use"] is True and fitted["decisions"] == 60
    assert fitted["shift"] < 0 or any(k["kind"] == "town" and k["weight"] < 1 for k in fitted["weights"])
    assert fitted["detail"]["cross_validated"]["calibrated"] < fitted["detail"]["cross_validated"]["defaults"]

    db = c.app.state.db
    ws_id = c.portal.call(lambda: _workspace_of(db, sid))
    assert C.current(ws_id) is not None and C.current("ws_someone_else") is None  # nothing shared

    shown = {x["id"]: x for x in c.get(f"/api/cases/{case_id}/subjects/{sid}").json()["candidates"]}
    assert shown["open1"]["explain"]["calibration"]["id"] == fitted["id"]

    assert c.put("/api/v2/scoring/calibration", json={"enabled": False}).json()["in_use"] is False
    assert C.current(ws_id) is None
    shown = {x["id"]: x for x in c.get(f"/api/cases/{case_id}/subjects/{sid}").json()["candidates"]}
    assert "calibration" not in shown["open1"]["explain"]  # the defaults again, at once

    c.put("/api/v2/scoring/calibration", json={"enabled": True})
    C._CACHE.clear()
    assert c.portal.call(lambda: C.refresh(db)) == 1 and C.current(ws_id).id == fitted["id"]  # every process
    rows = c.portal.call(lambda: _rows(db))
    assert [r.workspace_id for r in rows] == [ws_id]


async def _workspace_of(db, sid):
    async with db.session() as s:
        return (await s.get(SubjectRow, sid)).workspace_id


async def _rows(db):
    async with db.session() as s:
        return (await s.scalars(select(ScoringCalibrationRow))).all()


def test_only_admins_change_it(make_client):
    c = make_client(monitors_enabled="false")
    key = c.post("/api/keys", json={"name": "analyst", "role": "analyst"}).json()["key"]
    as_analyst = {"Authorization": f"Bearer {key}"}
    assert c.get("/api/v2/scoring/calibration", headers=as_analyst).status_code == 200
    assert c.post("/api/v2/scoring/calibration/fit", headers=as_analyst).status_code == 403
    assert c.put("/api/v2/scoring/calibration", json={"enabled": False}, headers=as_analyst).status_code == 403
