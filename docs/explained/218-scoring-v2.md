# Scoring v2: each kind of evidence weighed by how strongly it points to one person

The person search scores every candidate (an account, an address, a record) against what is known about the
person. Until now it added fixed points: 20 for each agreement, up to three, and minus 30 for each conflict. That
is easy to read but not calibrated: a profile showing the person's own email address and a profile in the same
town both got 20 points, though the first is close to proof and the second happens to thousands of people.

1.223.0 adds scoring v2, the first part of Argus 2.0's Phase 3 (intelligence). It is off by default: set
`ARGUS_SCORING=v2` to use it (Helm: `scoring.version: v2`).

## How it works

Each kind of evidence has a **likelihood ratio**: how many times more often it is seen when the candidate *is* the
person than when it is someone else.

| Evidence | Ratio | What it means |
|---|---|---|
| A known email address shown on it | 200 | decisive |
| A known phone number shown on it | 150 | decisive |
| The accounts link to each other | 100 | decisive |
| The same analytics ID on their websites | 50 | strong |
| The same picture; another register gives the same phone number | 20 | strong |
| Reuses a breached password with a known account | 10 | strong |
| Born about the same year | 6 | moderate |
| Names the known employer | 5 | moderate |
| The same name | 1.3 to 4 | weak to moderate, by how common the name is |
| A known school or past employer; both link to the same website | 3 | moderate |
| The same town | 2.5 (3 from another register) | weak |
| The same hours of the day; similar bios | 2 | weak |
| The same time zone | 1.5 | weak |
| A different birth year | 0.1 | strong, against |
| A different name | 0.15 | strong, against |
| A different place, time zone or posting hours | 0.4 | weak, against |

The score starts from **how the candidate was found** (its grade): a profile that links back to a known account
starts at 60%, a likely match at 45%, a probable one at 25% and a possible one at 10%. These are v1's base points,
so a candidate with no evidence either way scores the same in both versions.

Each piece of evidence then multiplies the odds by its ratio. The result is a probability, and **the score is that
probability out of 100**: 40 still means "possible". "Likely" starts at 85 (it was 70 until 1.225.0, when
measuring showed a calibrated 70 is wrong too often to be called likely: [220](220-scoring-quality.md)).
The score never reaches 0 or 100: an analyst decides.

### Evidence that says the same thing counts once

The same name on a profile and in its archived copy is one piece of evidence, not two. So is a town on the profile
and the same town from a register. v2 puts such evidence in one group and counts the strongest piece. The others
are shown as "counted once".

### Common names count for less

"The same name" counts 4 for a name that isn't on Argus's common-name list
([215](215-international-names.md)), 2 for a common surname, and 1.3 for a very common name such as "John Smith".
A match on a very common name alone stays weak.

### Old records say less

A register entry describes the person when it was made ([195](195-record-age.md)). On a record 10 years old or
more, what changes over a life (town, employer, phone number, time zone) counts at half its weight. From 20 years,
it counts at a quarter. A name and a birth year don't age, so they count in full.

## Every score explains itself

Each candidate scored by v2 carries an `explain` block, and the candidate card shows it:

- **each reason with its strength**: decisive, strong, moderate or weak, and whether it counts against;
- **the probability and where it started**, for example "94% likely theirs, from 45% for how it was found
  (strong)";
- **what would change the verdict, smallest step first.** For a candidate that isn't yet likely, this is the
  weakest single piece of evidence that would make it likely: usually "the same town" rather than "find their
  email address". For a likely one, it is the mildest conflict that would drop it. Nothing is suggested that
  contradicts evidence already there: a candidate with the same town is never told "a different place".

## Switching between v1 and v2

The reasons are the same sentences in both versions: v2 reads which kind each one is. A saved person scored by the
other version is rescored when it is next shown, so switching takes effect at once. It also changes back cleanly,
because the v2 explanation is removed when v1 scores again.

## Fixed along the way

The breach check ([119](119-breach-intelligence.md)) added "reuses a breached password with a known account" to a candidate's
reasons. The rescore that followed rebuilt the reasons from scratch, so the reason disappeared at once and never
counted. Rescoring now keeps it, in both versions.

## What comes next

- 1.224.0: name rarity from public name-frequency files (US Census surnames, US Social Security first names), so
  "the same name" is weighed by how many people share it, not just by a short list ([219](219-name-rarity.md)).
- 1.225.0: a labelled test set and measures of how well scores match decisions (precision of "likely",
  calibration error), as a release gate and per workspace.
- 1.226.0: each workspace's weights adjusted, within limits, from its own confirm and reject decisions.
