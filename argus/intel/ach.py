"""Analysis of competing hypotheses (1.237.0): one question, the possible answers, the evidence, and how each piece of
evidence bears on each answer.

The method is Richards Heuer's (*Psychology of Intelligence Analysis*, 1999, chapter 8). Its point is that evidence
**against** an answer is what separates the answers: a piece of evidence consistent with every answer tells nothing
apart, however much of it there is. So the answers are ranked by how much evidence is **inconsistent** with each,
fewest first, and the matrix says which evidence actually tells the answers apart.

Each cell is one of:

* ``CC`` very consistent, ``C`` consistent, ``N`` neutral or not applicable to this answer,
* ``I`` inconsistent, ``II`` very inconsistent,
* ``NA`` no view (not yet rated, or not rateable).

A piece of evidence weighs more the more credible and the more relevant it is (high, medium or low each). An
answer's **inconsistency** is the weighted sum of its ``I`` (1) and ``II`` (2) cells. Its **support** (the ``C`` and
``CC`` cells) is shown too, but never ranks it.

**Diagnostic** evidence is rated differently for at least two answers. Evidence rated the same way for every answer
it was rated for tells nothing apart, and the matrix says so.

**What the leading answer rests on**: for each piece of evidence, would the ranking's leader change without it? Those
whose removal would change the leader are the ones to check twice (Heuer's step 6, sensitivity).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

RATINGS = ("CC", "C", "N", "I", "II", "NA")
LEVELS = ("high", "medium", "low")
WEIGHT = {"high": 1.0, "medium": 0.7, "low": 0.4}
AGAINST = {"I": 1.0, "II": 2.0}
FOR = {"C": 1.0, "CC": 2.0}
MAX_HYPOTHESES = 12
MAX_EVIDENCE = 200
MAX_TEXT = 1000


@dataclass(frozen=True)
class Score:
    hypothesis: str
    inconsistency: float
    support: float
    rated: int


def weight(evidence: dict[str, Any]) -> float:
    return WEIGHT.get(str(evidence.get("credibility") or "medium"), 0.7) * WEIGHT.get(
        str(evidence.get("relevance") or "medium"), 0.7
    )


def cell(ratings: dict[str, str], evidence_id: str, hypothesis_id: str) -> str:
    value = ratings.get(f"{evidence_id}:{hypothesis_id}", "NA")
    return value if value in RATINGS else "NA"


def scores(matrix: dict[str, Any], *, without: str | None = None) -> list[Score]:
    """Each answer's weighted inconsistency and support; ``without`` leaves one piece of evidence out."""
    ratings = matrix.get("ratings") or {}
    out = []
    for h in matrix.get("hypotheses") or []:
        against = support = 0.0
        rated = 0
        for e in matrix.get("evidence") or []:
            if e["id"] == without:
                continue
            value = cell(ratings, e["id"], h["id"])
            if value == "NA":
                continue
            rated += 1
            against += AGAINST.get(value, 0.0) * weight(e)
            support += FOR.get(value, 0.0) * weight(e)
        out.append(Score(h["id"], round(against, 3), round(support, 3), rated))
    return out


def ranking(matrix: dict[str, Any], *, without: str | None = None) -> list[Score]:
    """Least inconsistent first; ties keep the order the answers were written in."""
    listed = scores(matrix, without=without)
    order = {s.hypothesis: n for n, s in enumerate(listed)}
    return sorted(listed, key=lambda s: (s.inconsistency, order[s.hypothesis]))


def leaders(ranked: list[Score]) -> list[str]:
    """The answers tied for least inconsistent (several when the evidence doesn't separate them)."""
    if not ranked:
        return []
    best = ranked[0].inconsistency
    return [s.hypothesis for s in ranked if s.inconsistency == best]


def diagnostic(matrix: dict[str, Any], evidence_id: str) -> bool:
    """Rated differently for at least two answers (N counts as a rating; NA does not)."""
    ratings = matrix.get("ratings") or {}
    values = {cell(ratings, evidence_id, h["id"]) for h in matrix.get("hypotheses") or []} - {"NA"}
    return len(values) > 1


def analyse(matrix: dict[str, Any]) -> dict[str, Any]:
    """Everything the matrix shows beside the cells: the ranking, the leaders, which evidence tells the answers
    apart, and which the leading answer rests on."""
    ranked = ranking(matrix)
    lead = leaders(ranked)
    rated_any = any(s.rated for s in ranked)
    evidence = matrix.get("evidence") or []
    rests_on = []
    if rated_any and len(lead) == 1:
        rests_on = [e["id"] for e in evidence if leaders(ranking(matrix, without=e["id"])) != lead]
    return {
        "ranking": [
            {"hypothesis": s.hypothesis, "inconsistency": s.inconsistency, "support": s.support, "rated": s.rated}
            for s in ranked
        ],
        "leading": lead if rated_any else [],
        "diagnostic": {e["id"]: diagnostic(matrix, e["id"]) for e in evidence},
        "rests_on": rests_on,
        "unrated": sum(
            1
            for e in evidence
            for h in matrix.get("hypotheses") or []
            if cell(matrix.get("ratings") or {}, e["id"], h["id"]) == "NA"
        ),
    }


def clean(matrix: dict[str, Any]) -> dict[str, Any]:
    """The matrix as stored: known fields only, text trimmed, ratings only for rows and columns that exist.
    Raises ValueError for a matrix that breaks the limits."""
    hypotheses = []
    seen: set[str] = set()
    for h in matrix.get("hypotheses") or []:
        hid, text = str(h.get("id") or "")[:16], " ".join(str(h.get("text") or "").split())[:MAX_TEXT]
        if hid and text and hid not in seen:
            seen.add(hid)
            hypotheses.append({"id": hid, "text": text})
    if len(hypotheses) > MAX_HYPOTHESES:
        raise ValueError(f"A question takes at most {MAX_HYPOTHESES} answers")
    evidence = []
    for e in matrix.get("evidence") or []:
        eid, text = str(e.get("id") or "")[:16], " ".join(str(e.get("text") or "").split())[:MAX_TEXT]
        if not eid or not text or eid in seen:
            continue
        seen.add(eid)
        row: dict[str, Any] = {"id": eid, "text": text,
                               "credibility": e.get("credibility") if e.get("credibility") in LEVELS else "medium",
                               "relevance": e.get("relevance") if e.get("relevance") in LEVELS else "medium"}  # fmt: skip
        ref = e.get("ref") or {}
        if ref.get("type") in ("item", "capture") and ref.get("id"):
            row["ref"] = {"type": ref["type"], "id": str(ref["id"])[:64]}
        evidence.append(row)
    if len(evidence) > MAX_EVIDENCE:
        raise ValueError(f"A question takes at most {MAX_EVIDENCE} pieces of evidence")
    rows, cols = {e["id"] for e in evidence}, {h["id"] for h in hypotheses}
    ratings = {}
    for key, value in (matrix.get("ratings") or {}).items():
        e_id, _, h_id = str(key).partition(":")
        if e_id in rows and h_id in cols and value in RATINGS and value != "NA":
            ratings[f"{e_id}:{h_id}"] = value
    return {"hypotheses": hypotheses, "evidence": evidence, "ratings": ratings}
