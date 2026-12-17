# Scoring quality: is "likely" right, and do the numbers mean what they say?

Scoring v2 ([218](218-scoring-v2.md)) turns evidence into a probability. Two questions decide whether it can be
trusted:

- **When it says "likely", how often is it right?** This is the *precision of likely*: of the candidates called
  likely, the share that turned out to be the person. The plan's target is at least 95%.
- **Does 80 mean 80%?** This is *calibration*. Put the candidates in ten bands by score (0–9, 10–19 and so on).
  In each band, compare the average score with how often those candidates were the person. The *calibration
  error* is the average gap, weighted by how many candidates are in each band. The target is 5% or less.

A third number, the **Brier score**, sums both up: the average squared gap between each probability and what
happened (1 if it was the person, 0 if not). Lower is better. Unlike the other two, it can't be gamed: calling
nobody "likely" gives perfect precision but a poor Brier score.

1.225.0 measures all three, for v1 and v2 side by side, and makes them a release gate.

## Where the answers come from

A measure needs candidates whose answer is known. Argus has three sources.

### A workspace's own decisions

Every candidate an analyst marked "theirs" or "not theirs" is a labelled example, with the evidence it had when it
was decided. Two kinds are left out:

- details confirmed because the analyst already knew them (`confirmed_from_known`): nobody judged them against the
  score;
- searches in **restricted cases**: only their members may see anything from them, even as numbers.

An example holds **kinds of evidence, never values**: "a known email address", "the same town", "a different
birth year", the record's age and the outcome. No names, addresses, links or usernames. So the set can be exported
and kept outside Argus:

| Where | What |
|---|---|
| `GET /api/v2/scoring/quality` (viewers) | This workspace: precision, recall and calibration bands for v1 and v2, and whether v2 meets the targets |
| `GET /api/v2/scoring/labelled` (analysts) | This workspace's examples, as a file to keep |
| Owner console → Data sources → **Scoring quality** | Every workspace together, numbers only |

Fewer than 30 decisions say little, so below that the numbers are shown but not judged ("not enough decisions
yet").

### A saved set

```bash
argus --scoring-check labelled.json
```

reads a file from `/api/v2/scoring/labelled` (or a bare list of examples), prints both scorings' numbers and exits
1 when v2 misses a target. `--min-precision` and `--max-calibration-error` set stricter targets. A file with an
unknown kind of evidence, a label other than 0 or 1, or a ratio that isn't a positive number is refused with the
example's number.

### A simulated set: the release gate

`tests/test_scoring_quality.py` draws 20,000 candidates from v2's own model of the evidence: for each one, whether
it is the person, then each comparison (name, town, birth year, email and so on) coming out the way the model
says it would for the person or for someone else. Scoring v2 must reach 95% precision of likely and 5% calibration
error on it, and beat v1's Brier score, or the test fails and the release stops.

**What this does and doesn't show.** The simulated set checks that the scoring does what its model says: that the
evidence is combined correctly, that "counted once" works, that the prior is applied once. If a change broke any
of that, scores would drift from the simulated truth and the gate would catch it. It does *not* show that the
model's numbers (an email address is worth 200 to one, a town 2.5) fit real cases. Only real decisions can. That
is what each workspace's report shows, and what 1.226.0's calibration adjusts
([221](221-scoring-calibration.md)).

The 1.172 comparison harness's consented test cases and the 1.196 recordings are collection tests: they check
that sources find what they should. They have no decisions in them, so they don't feed the labelled set.

## What the numbers showed, and the change it made

On the simulated set (seeds 1, 2, 3 and 7):

| | v1 | v2 at 70 | v2 at 85 |
|---|---|---|---|
| Precision of likely | 94% | about 91% | 95.5–96% |
| Calibration error | 7.2–7.6% | about 1% | about 1% |
| Brier score | 0.130 | 0.110 | 0.110 |

v2's scores are calibrated: a 70 is right about 70% of the time, which is exactly what a calibrated 70 should
mean, and too often wrong to be called "likely" under a 95% target. So **v2 now calls a candidate likely from 85**,
not 70. The score itself is unchanged: it is still the probability out of 100. Only the line for the word
"likely" moved. "Possible" still starts at 40, and v1 is unchanged.

v1's precision looks close, but its scores aren't probabilities: on the simulated set a v1 score in the 70s was
the person 89% of the time and one in the 50s 69%. Its numbers run low, which is its calibration error.

Candidates scoring 80 or more are still searched in turn (`AUTO_FOLLOW`). Searching a candidate is not a
decision, and an 80% candidate is worth following.

## Files

- `argus/intel/scoring_quality.py`: examples, measures, the report, the simulated set and loading a saved set.
- `argus/intel/scoring.py`: `evaluate_evidence` scores evidence that has already been read (what an example
  holds); `LIKELY` is 85.
- `argus/api/v2.py`, `argus/api/owner_console_routes.py`, `argus/web/js/admin.js`, `argus/cli/console.py`.
