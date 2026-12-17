"""Per-workspace calibration of scoring v2 (1.226.0): the weights adjusted to a workspace's own decisions.

Scoring v2's weights (:mod:`argus.intel.scoring`) are the same everywhere. A workspace whose analysts look for
people where towns say little, or where a shared employer says a lot, decides differently from the defaults: its
"theirs" and "not theirs" decisions show it. Calibration fits, from those decisions only:

* a **multiplier on each kind's weight** (on its log ratio): 1 keeps the default, 0.5 halves its effect on the
  odds' exponent, 1.5 strengthens it. Only kinds seen in at least :data:`MIN_KIND` decisions are adjusted;
* a **shift** of every candidate's log-odds, for a workspace where candidates are generally more or less often
  the person than the defaults assume.

It is kept within limits and close to the defaults:

* it starts from the defaults and is pulled back towards them (a penalty on the change in log-odds that weighs
  like :data:`PENALTY` decisions that agree with the defaults), so a few decisions move it a little and many move
  it more, and strong evidence (an email address) needs many more decisions to move than weak (a town);
* adjustments smaller than :data:`MIN_CHANGE` are dropped: the default stays;
* each multiplier stays within :data:`WEIGHT_BOUNDS` and the shift within :data:`SHIFT_BOUNDS`;
* it is used only when it predicts decisions it wasn't fitted on better than the defaults do (five-fold
  cross-validation of the log loss), and only from :data:`MIN_DECISIONS` decisions;
* **nothing is shared between workspaces**: each is fitted from its own decisions and applied to its own
  candidates only.

A workspace admin can turn it off (``PUT /api/v2/scoring/calibration``): the defaults apply again at once.

Fitting runs in the scheduler every :data:`FIT_EVERY` seconds (and on request). Every process holds the current
calibrations in memory (:func:`current`), refreshed every :data:`REFRESH_EVERY` seconds, so scoring never waits
on the database.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
from datetime import UTC, datetime
from typing import Any

from argus.intel import scoring
from argus.intel import scoring_quality as Q

log = logging.getLogger(__name__)

MIN_DECISIONS = 30
MIN_KIND = 8  # decisions with a kind of evidence before its weight is adjusted
PENALTY = 10.0  # pull towards the defaults, in decisions' worth
WEIGHT_BOUNDS = (0.5, 1.5)
MIN_CHANGE = 0.05  # smaller adjustments are noise: the default stays
SHIFT_BOUNDS = (-1.0, 1.0)  # log-odds: about a 2.7-fold change of the odds either way
FOLDS = 5
FIT_EVERY = 6 * 3600
REFRESH_EVERY = 300

_CACHE: dict[str, scoring.Calibration] = {}


# ---------------------------------------------------------------------------- fitting
def _rows(examples: list[dict[str, Any]]) -> list[tuple[float, dict[str, float], int]]:
    """Each example as (log-odds from the defaults' prior, {kind: log ratio counted}, label). The evidence that
    counts is chosen at the default weights: calibration moves weights by at most half, which rarely changes which
    piece of a group is the strongest."""
    out = []
    for e in examples:
        prior = scoring.PRIORS.get(e.get("grade") or "probable", scoring.PRIORS["probable"])
        x: dict[str, float] = {}
        for item in scoring.chosen(e.get("evidence") or [], record_years=e.get("record_years")).values():
            x[item["kind"]] = x.get(item["kind"], 0.0) + item["base"]
        out.append((math.log(prior / (1 - prior)), x, int(e["label"])))
    return out


def _clamp(value: float, bounds: tuple[float, float]) -> float:
    return min(bounds[1], max(bounds[0], value))


def _p(z: float) -> float:
    p = 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))
    return min(scoring.CLAMP, max(1 - scoring.CLAMP, p))


def _logit(base: float, x: dict[str, float], weights: dict[str, float], shift: float) -> float:
    return base + shift + sum(v * weights.get(k, 1.0) for k, v in x.items())


def _solve(a: list[list[float]], b: list[float]) -> list[float]:
    """Solve a x = b (a small, positive definite system) by Gaussian elimination."""
    n = len(b)
    m = [[*row, b[i]] for i, row in enumerate(a)]
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(m[r][col]))
        m[col], m[pivot] = m[pivot], m[col]
        if abs(m[col][col]) < 1e-12:
            return [0.0] * n
        for r in range(col + 1, n):
            f = m[r][col] / m[col][col]
            for c in range(col, n + 1):
                m[r][c] -= f * m[col][c]
    out = [0.0] * n
    for r in range(n - 1, -1, -1):
        out[r] = (m[r][n] - sum(m[r][c] * out[c] for c in range(r + 1, n))) / m[r][r]
    return out


def _fit(rows: list[tuple[float, dict[str, float], int]], kinds: list[str]) -> tuple[dict[str, float], float]:
    """Penalised logistic regression around the defaults (multipliers 1, shift 0), by projected Newton steps."""
    params = [0.0] + [1.0] * len(kinds)  # shift, then one multiplier per kind
    # A multiplier moves a kind's log ratio by (multiplier - 1) x log ratio: the penalty is on that change.
    scale = [1.0] + [max(1.0, math.log(scoring.KINDS[k].ratio) ** 2) for k in kinds]
    for _ in range(25):
        weights = dict(zip(kinds, params[1:], strict=True))
        n = len(params)
        grad = [0.0] * n
        hess = [[0.0] * n for _ in range(n)]
        for base, x, y in rows:
            p = 1 / (1 + math.exp(-max(-30.0, min(30.0, _logit(base, x, weights, params[0])))))
            f = [1.0] + [x.get(k, 0.0) for k in kinds]
            for i in range(n):
                grad[i] += (p - y) * f[i]
                for j in range(n):
                    hess[i][j] += p * (1 - p) * f[i] * f[j]
        for i in range(n):  # the pull towards the defaults, in log-odds: strong evidence needs more decisions to move
            grad[i] += PENALTY * scale[i] * (params[i] - (0.0 if i == 0 else 1.0))
            hess[i][i] += PENALTY * scale[i]
        step = _solve(hess, grad)
        new = [params[0] - step[0], *(params[i] - step[i] for i in range(1, n))]
        new = [_clamp(new[0], SHIFT_BOUNDS), *(_clamp(v, WEIGHT_BOUNDS) for v in new[1:])]
        moved = max(abs(a - b) for a, b in zip(new, params, strict=True))
        params = new
        if moved < 1e-6:
            break
    return {k: round(v, 3) for k, v in zip(kinds, params[1:], strict=True)}, round(params[0], 3)


def _log_loss(rows: list[tuple[float, dict[str, float], int]], weights: dict[str, float], shift: float) -> float:
    total = 0.0
    for base, x, y in rows:
        p = _p(_logit(base, x, weights, shift))
        total -= math.log(p if y else 1 - p)
    return total / len(rows) if rows else 0.0


def fit(examples: list[dict[str, Any]]) -> dict[str, Any]:
    """Fit a calibration to a workspace's labelled examples. Returns ``status`` ("fitted", or "defaults" with a
    ``reason``), the ``weights`` and ``shift``, the kinds it saw, cross-validated log loss of the defaults and of
    the calibration, and precision, calibration error and Brier score before and after."""
    n = len(examples)
    out: dict[str, Any] = {"decisions": n, "weights": {}, "shift": 0.0}
    if n < MIN_DECISIONS:
        return {**out, "status": "defaults", "reason": f"{n} decisions: calibration starts from {MIN_DECISIONS}"}
    rows = _rows(examples)
    seen: dict[str, int] = {}
    for _, x, _ in rows:
        for k in x:
            seen[k] = seen.get(k, 0) + 1
    kinds = sorted(k for k, c in seen.items() if c >= MIN_KIND)
    out["kinds"] = {k: seen[k] for k in sorted(seen)}
    default_cv = fitted_cv = 0.0
    for fold in range(FOLDS):
        train = [r for i, r in enumerate(rows) if i % FOLDS != fold]
        test = [r for i, r in enumerate(rows) if i % FOLDS == fold]
        if not test:
            continue
        w, s = _fit(train, kinds)
        default_cv += _log_loss(test, {}, 0.0) * len(test)
        fitted_cv += _log_loss(test, w, s) * len(test)
    out["cross_validated"] = {"defaults": round(default_cv / n, 4), "calibrated": round(fitted_cv / n, 4)}
    if fitted_cv >= default_cv:
        return {**out, "status": "defaults",
                "reason": "the defaults predict this workspace's decisions as well as a calibration would"}  # fmt: skip
    weights, shift = _fit(rows, kinds)
    weights = {k: round(v, 2) for k, v in weights.items() if abs(v - 1.0) >= MIN_CHANGE}
    shift = round(shift, 2) if abs(shift) >= MIN_CHANGE else 0.0
    out.update(status="fitted", weights=weights, shift=shift)
    out["before"] = _summary(
        Q.measure([(Q.v2_probability(e), int(e["label"])) for e in examples], scoring.LIKELY / 100)
    )
    out["after"] = _summary(Q.measure([(Q.v2_probability(e, weights or None, shift), int(e["label"])) for e in examples],
                                      scoring.LIKELY / 100))  # fmt: skip
    return out


def _summary(m: dict[str, Any]) -> dict[str, Any]:
    return {"precision": m["likely"]["precision"], "likely": m["likely"]["count"],
            "calibration_error": m["calibration_error"], "brier": m["brier"]}  # fmt: skip


def calibration_id(weights: dict[str, float], shift: float) -> str:
    text = json.dumps({"w": weights, "s": shift}, sort_keys=True)
    return "cal_" + hashlib.sha256(text.encode()).hexdigest()[:12]


def as_calibration(weights: dict[str, float], shift: float, decisions: int) -> scoring.Calibration:
    return scoring.Calibration(calibration_id(weights, shift), dict(weights), float(shift), int(decisions))


# ---------------------------------------------------------------------------- what every process holds
def current(workspace_id: str | None) -> scoring.Calibration | None:
    """The calibration in use for a workspace, or None for the defaults (none fitted, turned off, or v1)."""
    return _CACHE.get(workspace_id) if workspace_id else None


def install(workspace_id: str, calibration: scoring.Calibration | None) -> None:
    if calibration is None:
        _CACHE.pop(workspace_id, None)
    else:
        _CACHE[workspace_id] = calibration


def use(workspace_id: str | None) -> scoring.Calibration | None:
    """Score with a workspace's calibration for the rest of the current task (a request)."""
    cal = current(workspace_id)
    scoring._calibration.set(cal)
    return cal


# ---------------------------------------------------------------------------- storage
async def get(db: Any, workspace_id: str) -> dict[str, Any] | None:
    from argus.storage.db import ScoringCalibrationRow

    async with db.session() as s:
        row = await s.get(ScoringCalibrationRow, workspace_id)
    return _as_dict(row) if row is not None else None


def _as_dict(row: Any) -> dict[str, Any]:
    return {"enabled": bool(row.enabled), "status": row.status, "weights": dict(row.weights or {}),
            "shift": float(row.shift or 0.0), "decisions": int(row.decisions or 0),
            "fitted_at": row.fitted_at.isoformat() if row.fitted_at else None, "detail": dict(row.detail or {}),
            "id": calibration_id(dict(row.weights or {}), float(row.shift or 0.0)) if row.status == "fitted" else None}  # fmt: skip


async def save(db: Any, workspace_id: str, result: dict[str, Any] | None = None, *,
               enabled: bool | None = None) -> dict[str, Any]:  # fmt: skip
    """Store a fit (``result``) and/or the on/off switch, and update this process's copy."""
    from argus.storage.db import ScoringCalibrationRow

    async with db.session() as s, s.begin():
        row = await s.get(ScoringCalibrationRow, workspace_id)
        if row is None:
            row = ScoringCalibrationRow(workspace_id=workspace_id, enabled=True, status="defaults", weights={},
                                        shift=0.0, decisions=0, detail={})  # fmt: skip
            s.add(row)
        if result is not None:
            row.status = result["status"]
            row.weights = result["weights"] if result["status"] == "fitted" else {}
            row.shift = result["shift"] if result["status"] == "fitted" else 0.0
            row.decisions = result["decisions"]
            row.detail = {k: v for k, v in result.items() if k not in ("weights", "shift", "status", "decisions")}
            row.fitted_at = datetime.now(UTC)
        if enabled is not None:
            row.enabled = enabled
        out = _as_dict(row)
    install(workspace_id, _active(out))
    return out


def _active(saved: dict[str, Any]) -> scoring.Calibration | None:
    if not saved["enabled"] or saved["status"] != "fitted":
        return None
    return as_calibration(saved["weights"], saved["shift"], saved["decisions"])


async def fit_workspace(db: Any, workspace_id: str) -> dict[str, Any]:
    examples, _ = await Q.collect(db, workspace_id)
    result = await asyncio.to_thread(fit, examples)
    return await save(db, workspace_id, result)


async def refresh(db: Any) -> int:
    """Load every workspace's calibration in use into this process."""
    from sqlalchemy import select

    from argus.storage.db import ScoringCalibrationRow

    async with db.session() as s:
        rows = (await s.scalars(select(ScoringCalibrationRow))).all()
    fresh = {r.workspace_id: cal for r in rows if (cal := _active(_as_dict(r))) is not None}
    _CACHE.clear()
    _CACHE.update(fresh)
    return len(fresh)


async def fit_all(db: Any) -> int:
    """Fit every workspace that has saved person searches (the scheduler's pass)."""
    from sqlalchemy import select

    from argus.storage.db import SubjectRow

    async with db.session() as s:
        workspaces = (await s.scalars(select(SubjectRow.workspace_id).distinct())).all()
    for ws in workspaces:
        try:
            await fit_workspace(db, ws)
        except Exception:  # one workspace's failure doesn't stop the others
            log.exception("scoring calibration failed for a workspace")
    return len(workspaces)


async def run_forever(db: Any) -> None:
    """Every process: keep the calibrations in memory current."""
    while True:
        try:
            await refresh(db)
        except Exception:  # the database may be briefly away: keep what is held
            log.warning("could not refresh scoring calibrations", exc_info=True)
        await asyncio.sleep(REFRESH_EVERY)


async def fit_forever(db: Any) -> None:
    """The scheduler: fit every workspace again from its latest decisions."""
    while True:
        await fit_all(db)
        await asyncio.sleep(FIT_EVERY)
