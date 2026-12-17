# Calibration: scores adjusted to each workspace's own decisions

Scoring v2 ([218](218-scoring-v2.md)) uses one set of weights everywhere: a known email address makes a candidate
200 times likelier to be the person, a shared town 2.5 times. Those are good defaults, but workspaces differ. A team
that mostly looks for people in one city finds that a shared town says almost nothing. A team that investigates
staff of a few companies finds that a shared employer says a lot.

Their decisions show it. Every candidate marked "theirs" or "not theirs" is a labelled example
([220](220-scoring-quality.md)). From 1.226.0, Argus uses a workspace's own examples to adjust the weights for that
workspace.

## What is adjusted

Two kinds of number:

- **A multiplier on each kind of evidence.** It applies to the evidence's weight in log-odds. At 1, the default
  holds. At 0.5, a shared town counts 2.5^0.5 = 1.6 times instead of 2.5. At 1.5, it counts 2.5^1.5 = 4 times.
- **A shift for every candidate.** It applies before any evidence, for a workspace where candidates turn out to be
  the person more or less often than the defaults assume.

The grade priors, the groups (evidence that says the same thing counts once) and the record-age rule
([218](218-scoring-v2.md)) don't change.

## Kept within limits

The adjustment is deliberately cautious:

| Rule | Why |
|---|---|
| Nothing below 30 decisions | A few decisions say little |
| A kind is adjusted only once it has been seen in 8 decisions | No weight moves on two or three examples |
| Multipliers between 0.5 and 1.5; shift between −1 and +1 (odds ×0.37 to ×2.7) | A workspace can tune the defaults, not replace them |
| A pull back towards the defaults, measured in log-odds and as strong as 10 decisions | A few decisions move it a little, many move it more. Strong evidence (an email address, worth about 5.3 in log-odds) needs far more decisions to move than weak evidence (a town, about 0.9) |
| Changes under 0.05 are dropped | That much is noise |
| Used only if it predicts better than the defaults on decisions it wasn't fitted on | Five-fold cross-validation of the log loss. If the defaults do as well, they stay |
| Nothing is shared between workspaces | Each workspace is fitted only from its own decisions, and its adjustment applies only to its own candidates |

Restricted cases and details confirmed because they were already known are left out, as in
[220](220-scoring-quality.md).

## How it is fitted

The fit is penalised logistic regression around the defaults. Each decision is a row: the log-odds from its grade,
and the log ratio of each kind of evidence that counted. The fit finds the multipliers and shift that best predict
the decisions, less the pull back towards the defaults, within the bounds (projected Newton steps). The evidence
that counts in each group is chosen at the default weights. A multiplier between 0.5 and 1.5 rarely changes which
piece of a group is the strongest.

The scheduler fits every workspace with saved person searches every six hours. An administrator can also select
**Adjust now**. Every process keeps the current adjustments in memory and reloads them every five minutes, so
scoring never waits on the database.

## Where it shows

- **Settings → Workspace → Candidate scoring** (administrators). Shows whether the adjustment is in use, each
  adjusted weight next to its default, the cross-validated log loss of both, and the workspace's precision and
  calibration error. **Adjust now** fits again; **Turn off** brings back the default weights at once.
- **Each candidate**, under scoring v2: "Weights adjusted to this workspace's N decisions". The drivers, strengths
  and "would be likely with…" use the adjusted weights.
- **API:** `GET /api/v2/scoring/calibration` (viewers), `POST /api/v2/scoring/calibration/fit` and
  `PUT /api/v2/scoring/calibration {"enabled": false}` (administrators; both audited).

Adjusting or turning it off changes scores without a new search. Each adjustment has an id. A candidate scored
under another id (or none) is scored again the next time it is shown, as when `ARGUS_SCORING` is switched
([218](218-scoring-v2.md)).

## What it was checked against

`tests/test_calibration.py`:

- decisions drawn from the defaults' own model leave the defaults in place;
- a workspace where a shared town says nothing gets a town weight held at the 0.5 limit. Its scores predict new
  decisions better (lower Brier score) and stay within the 5% calibration target;
- deliberately absurd decisions (everyone with a known email address was someone else) move nothing past its
  limits;
- one workspace's adjustment never reaches another, turning it off takes effect at once, and every process picks
  it up.

## Files

- `argus/intel/calibration.py`: the fit, its limits, storage, and the copy every process holds.
- `argus/intel/scoring.py`: `Calibration`, `calibrated()` (the adjustment used inside a block) and `chosen()` (the
  evidence that counts).
- `argus/storage/subject_repo.py`: reading and changing a saved person search uses its workspace's adjustment.
- `argus/storage/migrations/versions/0065_scoring_calibrations.py`: one row per workspace, numbers only.
