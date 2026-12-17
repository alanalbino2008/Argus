"""How well scores match the truth (1.225.0): precision of "likely", calibration error and Brier score, for v1 and
v2 side by side.

Three ways to get a **labelled set** (candidates with whether they turned out to be the person):

* **a workspace's own decisions** (:func:`examples_from_subject`): every candidate an analyst marked theirs or not
  theirs, with the evidence it had when decided. Details confirmed because they were already known are left out:
  they were never judged. The set holds kinds of evidence, never values (no names, addresses or links), so it can
  be exported and kept (``GET /api/v2/scoring/labelled``);
* **a saved set** (a file of such examples): ``argus --scoring-check FILE``;
* **a simulated set** (:func:`simulate`): drawn from scoring v2's own model of the evidence. It checks that the
  scoring does what its model says (the release gate: ``tests/test_scoring_quality.py``), not that the model's
  numbers fit real cases. That is what a workspace's decisions show, and what 1.226.0's calibration adjusts.

The measures:

* **precision of "likely"**: of the candidates called likely, the share that were the person;
* **calibration error** (expected calibration error, ten bands): how far, on average, the scores are from how often
  candidates with those scores were the person. 0 is perfect;
* **Brier score**: the mean squared difference between probability and outcome. Lower is better; it rewards both
  calibration and telling the person from others.
"""

from __future__ import annotations

import random
from typing import Any

from argus.intel import scoring

V1_LIKELY = 0.70
TARGETS = {"precision": 0.95, "calibration_error": 0.05}
MIN_EXAMPLES = 30  # fewer decisions than this say little: shown, not judged


# ---------------------------------------------------------------------------- examples
def example(cand: dict[str, Any]) -> dict[str, Any] | None:
    """A decided candidate as a labelled example (kinds of evidence only), or None when it wasn't judged."""
    status = cand.get("status")
    if status not in ("confirmed", "rejected") or cand.get("confirmed_from_known"):
        return None
    items = scoring.evidence(list(cand.get("agree") or []), list(cand.get("conflict") or []))
    from argus.intel.subjects import record_age

    age = record_age(cand.get("facts") or {}) if cand.get("kind") == "record" else None
    return {
        "grade": cand.get("grade") or "probable",
        "record_years": age[1] if age else None,
        "evidence": [{"kind": i["kind"], "ratio": round(i["ratio"], 4), "against": i["against"]} for i in items],
        "agree": len(cand.get("agree") or []),
        "conflict": len(cand.get("conflict") or []),
        "label": 1 if status == "confirmed" else 0,
    }


def examples_from_subject(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [e for c in (data.get("candidates") or {}).values() if (e := example(c)) is not None]


MAX_SUBJECTS = 5_000  # the most recent; beyond that the report is a sample


async def collect(db: Any, workspace_id: str | None = None) -> tuple[list[dict[str, Any]], int]:
    """The labelled examples from saved person searches: one workspace's, or every workspace's (``None``, for the
    owner console's numbers). Searches in restricted cases are left out. Returns (examples, searches read)."""
    from sqlalchemy import select

    from argus.storage.db import CaseRow, SubjectRow

    stmt = (select(SubjectRow.data).join(CaseRow, CaseRow.id == SubjectRow.case_id)
            .where(CaseRow.restricted.is_(False)).order_by(SubjectRow.updated_at.desc()).limit(MAX_SUBJECTS))  # fmt: skip
    if workspace_id is not None:
        stmt = stmt.where(SubjectRow.workspace_id == workspace_id)
    async with db.session() as s:
        rows = (await s.execute(stmt)).scalars().all()
    out: list[dict[str, Any]] = []
    for data in rows:
        out.extend(examples_from_subject(data or {}))
    return out, len(rows)


def labelled_export(examples: list[dict[str, Any]]) -> dict[str, Any]:
    """The labelled set as a file to keep: kinds of evidence and outcomes only."""
    from datetime import UTC, datetime

    return {"format": "argus-scoring-labelled/1", "generated_at": datetime.now(UTC).isoformat(),
            "note": "Kinds of evidence and whether each candidate was the person; no names, addresses or links.",
            "examples": examples}  # fmt: skip


def load(doc: Any) -> list[dict[str, Any]]:
    """Examples from a saved file (an export, or a bare list), checked so a bad file fails clearly."""
    examples = doc.get("examples") if isinstance(doc, dict) else doc
    if not isinstance(examples, list):
        raise ValueError("expected a list of examples, or an object with 'examples'")
    out = []
    for i, e in enumerate(examples):
        if not isinstance(e, dict) or e.get("label") not in (0, 1) or not isinstance(e.get("evidence", []), list):
            raise ValueError(f"example {i} needs a label of 0 or 1 and a list of evidence")
        for item in e.get("evidence") or []:
            if not isinstance(item, dict) or item.get("kind") not in scoring.KINDS:
                raise ValueError(f"example {i} has evidence of an unknown kind: {item!r:.60}")
            ratio = item.get("ratio")
            if ratio is not None and (isinstance(ratio, bool) or not isinstance(ratio, int | float) or ratio <= 0):
                raise ValueError(f"example {i} has a ratio that isn't a positive number: {ratio!r:.30}")
        out.append(e)
    return out


# ---------------------------------------------------------------------------- the two scorings
def v1_probability(ex: dict[str, Any]) -> float:
    """v1's score out of 100, read as a probability (as an analyst reads it)."""
    from argus.intel.subjects import AGE_COSTS, GRADE_POINTS

    points = GRADE_POINTS.get(ex.get("grade") or "probable", 25) + 20 * min(3, int(ex.get("agree") or 0))
    points -= 30 * int(ex.get("conflict") or 0)
    years = ex.get("record_years")
    if years:
        points -= next((cost for at, cost in AGE_COSTS if years >= at), 0)
    return max(0, min(100, points)) / 100


def v2_probability(ex: dict[str, Any], weights: dict[str, float] | None = None, shift: float = 0.0) -> float:
    return float(scoring.evaluate_evidence(ex.get("evidence") or [], grade=ex.get("grade"), shift=shift,
                                           record_years=ex.get("record_years"), weights=weights)["probability"])  # fmt: skip


# ---------------------------------------------------------------------------- measures
def measure(pairs: list[tuple[float, int]], likely: float) -> dict[str, Any]:
    """Precision and recall of "likely" (probability >= ``likely``), calibration error, Brier score and the ten
    calibration bands, for (probability, outcome) pairs."""
    n = len(pairs)
    positives = sum(y for _, y in pairs)
    called = [y for p, y in pairs if p >= likely]
    bands = []
    error = 0.0
    for b in range(10):
        low, high = b / 10, (b + 1) / 10
        inside = [(p, y) for p, y in pairs if low <= p < high or (b == 9 and p == 1.0)]
        if not inside:
            continue
        predicted = sum(p for p, _ in inside) / len(inside)
        observed = sum(y for _, y in inside) / len(inside)
        error += len(inside) * abs(predicted - observed)
        bands.append({"from": low, "to": high, "count": len(inside), "predicted": round(predicted, 3),
                      "observed": round(observed, 3)})  # fmt: skip
    return {
        "examples": n,
        "theirs": positives,
        "likely": {
            "threshold": likely,
            "count": len(called),
            "precision": round(sum(called) / len(called), 4) if called else None,
            "recall": round(sum(called) / positives, 4) if positives else None,
        },
        "calibration_error": round(error / n, 4) if n else None,
        "brier": round(sum((p - y) ** 2 for p, y in pairs) / n, 4) if n else None,
        "bands": bands,
    }


def report(examples: list[dict[str, Any]], weights: dict[str, float] | None = None) -> dict[str, Any]:
    """v1 and v2 measured on the same examples, and whether v2 meets the targets."""
    labels = [int(e["label"]) for e in examples]
    v1 = measure([(v1_probability(e), y) for e, y in zip(examples, labels, strict=True)], V1_LIKELY)
    v2 = measure([(v2_probability(e, weights), y) for e, y in zip(examples, labels, strict=True)],
                 scoring.LIKELY / 100)  # fmt: skip
    return {"examples": len(examples), "enough": len(examples) >= MIN_EXAMPLES, "v1": v1, "v2": v2,
            "targets": TARGETS, "misses": misses(v2)}  # fmt: skip


def misses(m: dict[str, Any], targets: dict[str, float] | None = None) -> list[str]:
    """The targets a measure misses (empty when it meets them all)."""
    t = {**TARGETS, **(targets or {})}
    out = []
    precision = m["likely"]["precision"]
    if precision is not None and precision < t["precision"]:
        out.append(f"precision of likely {precision:.1%} is under {t['precision']:.0%}")
    if m["calibration_error"] is not None and m["calibration_error"] > t["calibration_error"]:
        out.append(f"calibration error {m['calibration_error']:.1%} is over {t['calibration_error']:.0%}")
    return out


# ---------------------------------------------------------------------------- simulated set
# How often each comparison comes out each way when the candidate IS the person: (agrees, conflicts). When it
# isn't, agreement is that much rarer (divided by the kind's ratio) and conflict that much commoner.
_PAIRED = {"name": (0.60, 0.075), "town": (0.35, 0.12), "birth_year": (0.10, 0.01), "time_zone": (0.10, 0.04),
           "hours": (0.10, 0.04)}  # fmt: skip
_CONFLICTS = {"name": "name_conflict", "town": "place_conflict", "birth_year": "birth_conflict",
              "time_zone": "time_zone_conflict", "hours": "hours_conflict"}  # fmt: skip
_SINGLE = {"email": 0.05, "phone": 0.03, "link": 0.06, "analytics": 0.02, "picture": 0.15, "employer": 0.12,
           "school": 0.05, "shared_site": 0.08, "bio": 0.15, "past_employer": 0.04}  # fmt: skip
_GRADES = (("verified", 0.10), ("strong", 0.25), ("probable", 0.45), ("possible", 0.20))
_NAME_RATIO = 4.0


def _rates(kind: str, agrees: float, conflicts: float, same: bool) -> tuple[float, float]:
    ratio = _NAME_RATIO if kind == "name" else scoring.KINDS[kind].ratio
    against = scoring.KINDS[_CONFLICTS[kind]].ratio
    return (agrees, conflicts) if same else (agrees / ratio, conflicts / against)


def _no_evidence_ratio() -> float:
    """P(no evidence at all | the person) / P(no evidence at all | someone else), below 1: the person usually shows
    something. v2's prior is the chance *after* seeing none of the evidence, so the simulated share of candidates
    who are the person is set above the prior by this much."""
    same = other = 1.0
    for kind, (a, c) in _PAIRED.items():
        sa, sc = _rates(kind, a, c, True)
        oa, oc = _rates(kind, a, c, False)
        same, other = same * (1 - sa - sc), other * (1 - oa - oc)
    for kind, a in _SINGLE.items():
        same, other = same * (1 - a), other * (1 - a / scoring.KINDS[kind].ratio)
    return same / other


def simulate(n: int = 20_000, seed: int = 7) -> list[dict[str, Any]]:
    """A labelled set drawn from scoring v2's model: each comparison independent, each kind as likely as its ratio
    says. Deterministic for a seed."""
    rng = random.Random(seed)
    absent = _no_evidence_ratio()
    out = []
    for _ in range(n):
        grade = rng.choices([g for g, _ in _GRADES], [w for _, w in _GRADES])[0]
        odds = scoring.PRIORS[grade] / (1 - scoring.PRIORS[grade]) / absent
        same = rng.random() < odds / (1 + odds)
        items: list[dict[str, Any]] = []
        for kind, (a, c) in _PAIRED.items():
            pa, pc = _rates(kind, a, c, same)
            u = rng.random()
            if u < pa:
                items.append({"kind": kind, "ratio": _NAME_RATIO if kind == "name" else None, "against": False})
            elif u < pa + pc:
                items.append({"kind": _CONFLICTS[kind], "against": True})
        for kind, a in _SINGLE.items():
            if rng.random() < (a if same else a / scoring.KINDS[kind].ratio):
                items.append({"kind": kind, "against": False})
        out.append({"grade": grade, "record_years": None, "evidence": items, "label": int(same),
                    "agree": sum(1 for i in items if not i["against"]),
                    "conflict": sum(1 for i in items if i["against"])})  # fmt: skip
    return out
