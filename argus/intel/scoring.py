"""Scoring v2 (1.223.0, Argus 2.0): how likely a candidate is the person, from how strongly each piece of evidence
points to one owner.

v1 adds fixed points: 20 for each agreement (up to three) and takes 30 for each conflict, so a shared email
address and a shared town count the same. v2 gives each kind of evidence its own **likelihood ratio**: how many
times more often it is seen when the candidate *is* the person than when it is someone else. A known email address
shown on a profile is about 200 times likelier for the person; a shared town about 2.5 times.

* It starts from the **prior**: how the candidate was found (its grade). These are v1's base points read as a
  probability, so a candidate with no evidence either way scores the same in both.
* Each kind of evidence multiplies the odds by its ratio (added as log-odds). Evidence that says the same thing
  twice (the same name on the profile and in an archived copy; a town from the profile and from a register) is one
  **group** and counts once, at its strongest.
* **Names count by how common they are**: the same rare name says more than the same "John Smith"
  (:func:`argus.intel.names.commonness`).
* **Old records say less**: on a register entry 10 years old or more, what changes over a life (town, employer,
  phone number, time zone) counts at half its weight, and at a quarter from 20 years. Names and birth years don't
  age.
* The **score** is the probability out of 100. "Likely" starts at 85 (1.225.0), where about 95 in 100 are right;
  "possible" at 40.

* Each workspace can be **calibrated** from its own decisions (1.226.0, :mod:`argus.intel.calibration`): bounded
  multipliers on each kind's weight and a shift of the prior, set for the duration of a call with
  :func:`calibrated`.

Every score explains itself: what moved it most (``drivers``) and what would change the verdict (``flips``).

The reasons themselves are v1's sentences, unchanged: :func:`kind_of` reads which kind each one is, so v1 and v2
score the same evidence and either can be switched on (``ARGUS_SCORING``).
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from argus.intel.name_frequency import namesakes
from argus.intel.names import commonness

# 1.225.0: "likely" from 85. The score is a probability, so the share of "likely" candidates that are right is about
# their average score: from 70 that is about 90%; from 85, 95% (measured on a set drawn from this model:
# :mod:`argus.intel.scoring_quality`). v1 keeps 70.
LIKELY, POSSIBLE = 85, 40
# v1's base points per grade, read as the probability before any evidence.
PRIORS = {"verified": 0.60, "strong": 0.45, "probable": 0.25, "possible": 0.10}
AGE_WEIGHTS = ((20, 0.25), (10, 0.5))  # (years, weight of mutable evidence)
CLAMP = 0.99  # never certain either way (1-99): an analyst decides


@dataclass(frozen=True)
class Calibration:
    """A workspace's adjustment of the default weights (1.226.0): ``weights`` multiply a kind's log ratio, ``shift``
    is added to every candidate's log-odds. ``id`` changes whenever they do, so scores made before are redone."""

    id: str
    weights: dict[str, float] = field(default_factory=dict)
    shift: float = 0.0
    decisions: int = 0


_calibration: ContextVar[Calibration | None] = ContextVar("argus_scoring_calibration", default=None)


@contextmanager
def calibrated(calibration: Calibration | None) -> Iterator[None]:
    """Score with a workspace's calibration (``None``: the defaults) inside the block."""
    token = _calibration.set(calibration)
    try:
        yield
    finally:
        _calibration.reset(token)


def current_calibration() -> Calibration | None:
    return _calibration.get()


@dataclass(frozen=True)
class Kind:
    key: str
    label: str  # how the evidence is named in explanations
    ratio: float  # likelihood ratio: >1 for the person, <1 against
    group: str  # evidence of one group says the same thing: it counts once, at its strongest


KINDS: dict[str, Kind] = {
    k.key: k
    for k in (
        # ---- for the person
        Kind("email", "shows a known email address", 200.0, "email"),
        Kind("phone", "shows a known phone number", 150.0, "phone"),
        Kind("link", "the accounts link to each other", 100.0, "link"),
        Kind("analytics", "the same analytics ID on their websites", 50.0, "analytics"),
        Kind("picture", "the same picture", 20.0, "picture"),
        Kind("register_phone", "another register gives the same phone number", 20.0, "phone"),
        Kind("breach_password", "reuses a breached password with a known account", 10.0, "breach_password"),
        Kind("birth_year", "born about the same year", 6.0, "birth_year"),
        Kind("employer", "names the known employer", 5.0, "employer"),
        Kind("name", "the same name", 4.0, "name"),
        Kind("register_employer", "another register gives the same employer", 4.0, "employer"),
        Kind("past_employer", "names a known past employer", 3.0, "past_employer"),
        Kind("school", "names a known school", 3.0, "school"),
        Kind("shared_site", "both link to the same website", 3.0, "shared_site"),
        Kind("register_town", "another register gives the same town", 3.0, "town"),
        Kind("name_history", "showed the same name before", 3.0, "name"),
        Kind("town", "the same town", 2.5, "town"),
        Kind("hours", "posts at the same hours of the day", 2.0, "hours"),
        Kind("bio", "similar bios", 2.0, "bio"),
        Kind("time_zone", "works in the same time zone", 1.5, "time_zone"),
        Kind("other", "another agreement", 2.0, "other"),
        # ---- against
        Kind("birth_conflict", "a different birth year", 0.1, "birth_conflict"),
        Kind("name_conflict", "a different name", 0.15, "name_conflict"),
        Kind("place_conflict", "a different place", 0.4, "place_conflict"),
        Kind("time_zone_conflict", "works in another time zone", 0.4, "time_zone_conflict"),
        Kind("hours_conflict", "posts at other hours of the day", 0.4, "hours_conflict"),
        Kind("other_conflict", "another conflict", 0.3, "other_conflict"),
    )
}
# What an old record may have wrong now, by group (a register's town ages like a profile's).
_MUTABLE_GROUPS = frozenset({"town", "employer", "phone", "time_zone", "hours"})

# v1's reason sentences, in the order they are tried. A reason a confirmed account shares ("shares the same profile
# picture with a confirmed account (...)") is read by what it shares.
_AGREE: tuple[tuple[str, str], ...] = (
    (r"^shows a known email address", "email"),
    (r"^the same public email address", "email"),
    (r"^shows a known phone number", "phone"),
    (r"^(the other profile links to this one|this profile links to the other one|one links to the other)", "link"),
    (r"^the same analytics id", "analytics"),
    (r"^(the same profile (photo|picture)|uses the same picture)", "picture"),
    (r"^(a confirmed record|another register) gives the same phone number", "register_phone"),
    (r"^reuses a breached password", "breach_password"),
    (r"^(a confirmed record|another register) gives the same employer", "register_employer"),
    (r"^(a confirmed record|another register) gives the same town", "register_town"),
    (r"^born about the same year", "birth_year"),
    (r"^names the known employer", "employer"),
    (r"^names a known past employer", "past_employer"),
    (r"^names a known school", "school"),
    (r"^showed the same name in an archived copy", "name_history"),
    (r"^the same name \(", "name"),
    (r"^(mentions the known town|the same place \()", "town"),
    (r"^posts at the same hours of the day", "hours"),
    (r"^works in the same time zone", "time_zone"),
    (r"^both link to ", "shared_site"),
    (r"^similar bios", "bio"),
)
_AGAINST: tuple[tuple[str, str], ...] = (
    (r"^born in \d{4}, not ", "birth_conflict"),
    (r"^different names \(", "name_conflict"),
    (r"^different places \(", "place_conflict"),
    (r"^works in utc", "time_zone_conflict"),
    (r"^posts at other hours of the day", "hours_conflict"),
)
# A conflict and the agreement it contradicts: one can't be suggested while the other is already there.
OPPOSITE = {"place_conflict": "town", "name_conflict": "name", "birth_conflict": "birth_year",
            "time_zone_conflict": "time_zone", "hours_conflict": "hours"}  # fmt: skip
OPPOSITE.update({v: k for k, v in list(OPPOSITE.items())})
_SHARED = re.compile(r"^shares (.+) with a confirmed account \(.*\)$", re.IGNORECASE)
_NAME = re.compile(r"\(([^()]+)\)")
NAME_RATIOS = {"very common": 1.3, "common": 2.0, "": 4.0}


def kind_of(reason: str, *, against: bool = False) -> str:
    """Which kind of evidence a v1 reason sentence is ("other" or "other_conflict" when it isn't known)."""
    text = reason.strip()
    shared = _SHARED.match(text)
    if shared:
        text = shared.group(1)
    low = text.lower()
    for pattern, key in _AGAINST if against else _AGREE:
        if re.match(pattern, low):
            return key
    return "other_conflict" if against else "other"


# 1.224.0: by about how many people in the US share the full name (:mod:`argus.intel.name_frequency`).
NAMESAKE_RATIOS = ((10_000, 1.3), (1_000, 2.0), (100, 3.0), (10, 4.5), (0, 6.0))


def name_ratio(name: str) -> tuple[float, str]:
    """How much "the same name" counts, and why: by its namesakes when the name-frequency files are loaded and
    know both parts of it, else by the built-in list of common names."""
    people = namesakes(name)
    if people is not None:
        ratio = next(r for at, r in NAMESAKE_RATIOS if people >= at)
        about = f"about {people:,} people in the US" if people >= 10 else "fewer than 10 people in the US"
        return ratio, f"{about} have this name (US Census Bureau and Social Security counts)"
    how = commonness(name)
    return NAME_RATIOS.get(how, NAME_RATIOS[""]), (f"a {how} name" if how else "")


def ratio_of(kind: str, reason: str) -> float:
    """A reason's likelihood ratio: its kind's, or for a name, by how common the name is."""
    return explained_ratio(kind, reason)[0]


def explained_ratio(kind: str, reason: str) -> tuple[float, str]:
    if kind in ("name", "name_history"):
        found = _NAME.search(reason)
        base, note = name_ratio(found.group(1)) if found else (NAME_RATIOS[""], "")
        return (base if kind == "name" else min(base, KINDS["name_history"].ratio)), note
    return KINDS[kind].ratio, ""


def _logit(p: float) -> float:
    return math.log(p / (1 - p))


def _prob(x: float) -> float:
    return 1 / (1 + math.exp(-x))


def age_weight(years: int | None) -> float:
    """How much an old record's mutable evidence counts (1 when newer than 10 years or undated)."""
    for at, weight in AGE_WEIGHTS:
        if years is not None and years >= at:
            return weight
    return 1.0


def verdict_of(points: int, has_conflict: bool, has_agree: bool) -> str:
    if has_conflict and (not has_agree or points < POSSIBLE):
        return "unlikely"
    if points >= LIKELY:
        return "likely"
    if points >= POSSIBLE:
        return "possible"
    return "weak"


def _strength(ratio: float) -> str:
    big = round(ratio if ratio >= 1 else 1 / ratio, 6)
    if big >= 100:
        return "decisive"
    if big >= 10:
        return "strong"
    if big >= 3:
        return "moderate"
    return "weak"


def evidence(agree: list[str], conflict: list[str]) -> list[dict[str, Any]]:
    """Each v1 reason as a piece of evidence: its kind, likelihood ratio and (for a name) why."""
    out = []
    for reason, against in [*((r, False) for r in agree), *((r, True) for r in conflict)]:
        kind = kind_of(reason, against=against)
        ratio, note = explained_ratio(kind, reason)
        out.append({"reason": reason, "kind": kind, "ratio": ratio, "note": note, "against": against})
    return out


def evaluate(agree: list[str], conflict: list[str], *, grade: str | None, record_years: int | None = None,
             weights: dict[str, float] | None = None) -> dict[str, Any]:  # fmt: skip
    """The v2 score of a candidate from its reasons.

    ``grade``: how it was found (the prior); ``record_years``: the age of the register entry it is, for its mutable
    evidence; ``weights``: per-kind multipliers of the log ratio, 1 when absent. Without ``weights``, the workspace
    calibration set with :func:`calibrated` applies (1.226.0).
    Returns ``score`` (0-100), ``verdict``, ``probability`` and ``explain`` (drivers and flips)."""
    cal = current_calibration() if weights is None else None
    if cal is not None:
        return evaluate_evidence(evidence(agree, conflict), grade=grade, record_years=record_years,
                                 weights=cal.weights, shift=cal.shift,
                                 calibration={"id": cal.id, "decisions": cal.decisions})  # fmt: skip
    return evaluate_evidence(evidence(agree, conflict), grade=grade, record_years=record_years, weights=weights)


def chosen(items: list[dict[str, Any]], *, record_years: int | None = None,
           weights: dict[str, float] | None = None) -> dict[str, dict[str, Any]]:  # fmt: skip
    """The evidence that counts: for each group, its strongest piece (``kind``, ``log_ratio`` after weights and
    record age, ``base``: the log ratio before weights, ``against``, ``reason``, ``note``)."""
    aged = age_weight(record_years)
    best: dict[str, dict[str, Any]] = {}  # group -> its strongest piece of evidence
    for item in items:
        kind = item["kind"] if item["kind"] in KINDS else ("other_conflict" if item.get("against") else "other")
        spec = KINDS[kind]
        base = math.log(max(1e-6, float(item.get("ratio") or spec.ratio)))
        if spec.group in _MUTABLE_GROUPS:
            base *= aged
        log_ratio = base * (weights or {}).get(kind, 1.0)
        current = best.get(spec.group)
        if current is None or abs(log_ratio) > abs(current["log_ratio"]):
            best[spec.group] = {"reason": item.get("reason") or spec.label, "kind": kind, "log_ratio": log_ratio,
                                "base": base, "against": bool(item.get("against")),
                                "note": item.get("note") or ""}  # fmt: skip
    return best


def evaluate_evidence(items: list[dict[str, Any]], *, grade: str | None, record_years: int | None = None,
                      weights: dict[str, float] | None = None, shift: float = 0.0,
                      calibration: dict[str, Any] | None = None) -> dict[str, Any]:  # fmt: skip
    """:func:`evaluate` for evidence already read (``kind``, ``ratio``, ``against``, and ``reason``/``note`` for the
    explanation): what a labelled set (:mod:`argus.intel.scoring_quality`) holds. ``shift`` is added to the
    log-odds (a calibration's); ``calibration`` is noted in the explanation."""
    prior = PRIORS.get(grade or "probable", PRIORS["probable"])
    aged = age_weight(record_years)
    best = chosen(items, record_years=record_years, weights=weights)
    logit = _logit(prior) + shift + sum(e["log_ratio"] for e in best.values())
    probability = min(CLAMP, max(1 - CLAMP, _prob(logit)))
    points = round(probability * 100)
    has_agree = any(not e["against"] for e in best.values())
    has_conflict = any(e["against"] for e in best.values())
    verdict = verdict_of(points, has_conflict, has_agree)
    drivers = sorted(best.values(), key=lambda e: -abs(e["log_ratio"]))
    return {
        "score": points,
        "verdict": verdict,
        "probability": round(probability, 4),
        "explain": {
            "version": 2,
            "prior": prior,
            "grade": grade or "probable",
            "record_weight": aged if aged < 1 else None,
            "drivers": [
                {
                    "reason": e["reason"],
                    "kind": e["kind"],
                    "label": KINDS[e["kind"]].label,
                    "factor": round(math.exp(e["log_ratio"]), 2),
                    "strength": _strength(math.exp(e["log_ratio"])),
                    "against": e["against"],
                    **({"note": e["note"]} if e["note"] else {}),
                }
                for e in drivers
            ],
            "counted_once": sorted({str(i.get("reason") or "") for i in items} - {e["reason"] for e in drivers} - {""}),
            "flips": flips(logit, verdict, best, has_conflict, weights),
            **({"calibration": calibration} if calibration else {}),
        },
    }


def _weighted(kind: Kind, weights: dict[str, float] | None) -> float:
    return math.log(kind.ratio) * (weights or {}).get(kind.key, 1.0)


def flips(logit: float, verdict: str, best: dict[str, dict[str, Any]], has_conflict: bool,
          weights: dict[str, float] | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """What would change the verdict, smallest step first: for a candidate not yet likely, the evidence not yet seen
    that would make it likely on its own (the weakest that would do); for a likely one, the conflicts that would drop
    it below likely (the mildest first)."""
    out: list[dict[str, Any]] = []
    if verdict == "likely":
        for kind in sorted((k for k in KINDS.values() if k.ratio < 1 and k.key != "other_conflict"),
                           key=lambda k: -k.ratio):  # fmt: skip
            if kind.group in best or OPPOSITE.get(kind.group) in best:
                continue
            after = round(min(CLAMP, max(1 - CLAMP, _prob(logit + _weighted(kind, weights)))) * 100)
            if after < LIKELY:
                out.append({"kind": kind.key, "label": kind.label, "score": after,
                            "verdict": verdict_of(after, True, True)})  # fmt: skip
        return out[:3]
    for kind in sorted((k for k in KINDS.values() if k.ratio > 1 and k.key != "other"), key=lambda k: k.ratio):
        if kind.group in best or OPPOSITE.get(kind.group) in best:
            continue
        after = round(min(CLAMP, max(1 - CLAMP, _prob(logit + _weighted(kind, weights)))) * 100)
        if after >= LIKELY and verdict_of(after, has_conflict, True) == "likely":
            out.append({"kind": kind.key, "label": kind.label, "score": after, "verdict": "likely"})
    return out[:3]
