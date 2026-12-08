# Same person or a namesake? Competing identity hypotheses

A finding that shares a person's name, town and employer looks like theirs. But another person with the same
name could work at the same place in the same town. Shared details like these fit both people equally well.
Marking the finding "theirs" or "not theirs" too early hides that question.

**Same person?** (1.164.0) keeps three possibilities side by side for each finding:

| Possibility | Meaning |
|---|---|
| **It is theirs** | The finding is the person's. |
| **A namesake's** | It belongs to someone else with the same name. If you know of one, describe them ("Jane Doe, the nurse in Bristol"). |
| **Can't tell yet** | The evidence doesn't tell them apart. |

## Where to find it

In a case's **People** tab, every finding has a **Same person?** button next to Challenge. The dialog weighs
the finding at once. The finding then carries a pill ("Hypotheses: Unresolved", "Same person" or "A
namesake"), updated whenever the weighing or your evidence changes. **Keep the weighing as a note** saves it to
the case.

## How the evidence is sorted

The reasons come from scoring the finding with itself taken out of the known details (as Challenge does), plus
what contradicts it. Each piece of evidence is sorted by what it can tell apart:

| Kind | Examples | It |
|---|---|---|
| **Fits both** | the same name, the same town, the known employer, a known school, the same time zone, a similar bio, the same username | fits both possibilities and singles out neither. It is shown under each one as "fits it, and the other too". |
| **Only the person** | a known email or phone shown on it (strong), a link to or from a confirmed account (strong), the same profile photo (strong), born about the same year (moderate), shared with a confirmed account (moderate) | supports "theirs" and weakens "a namesake" |
| **Someone else** | a different year of birth (strong), a different name, town or time zone (moderate), other hours of activity (weak) | supports "a namesake" and weakens "theirs" |
| **Wrong data** | an account dated before its platform opened | says nothing about who it is |

A namesake count from Challenge (three or more accounts under the same name on the same site) adds weak
support for "a namesake".

## Which leads

* **Theirs** leads when what only they would have weighs at least 3 (one strong piece) more than what points to
  someone else.
* **A namesake** leads the same way the other round.
* Otherwise **Can't tell yet** leads, and the dialog says why:
  * when shared details are all there is: "What it shares (the same name, the same place, names the known
    employer) would fit a namesake just as well";
  * when strong evidence points both ways: "one side is wrong, or two people's details are mixed in it".

## What would tell them apart

The details the person is known by that the finding doesn't show yet, the most telling first:

1. **Year of birth**: known, but not given by the finding.
2. **A contact detail**: none of the known emails or phones appears on it.
3. **Who held which role at the employer, and when**: when the finding shares the employer. Two people with the
   same name can work at one place; a dated record naming the role-holder tells them apart. **Check coverage**
   opens the coverage check with the role and the employer filled in.
4. **The profile picture**, matched with a known photo.
5. **Links to their other accounts**.
6. **The middle name**, when it is known and the finding shows only two names.

## Your own evidence

Add what you found yourself, such as a register entry, a document or a conversation. Say which possibility it
supports, how strongly (strong 3, moderate 2, weak 1), and optionally its source (a web address, or an item or
evidence id in the case). Evidence for "theirs" weakens "a namesake" and the other way round. Each piece shows
who added it and when, and can be removed. A finding holds up to 30 pieces.

## API

* `POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses` takes `other` and
  `save`. It returns `leading`, `why`, `weights` and `hypotheses`. Each hypothesis has `key`, `label`,
  `standing` (`leading`, `open` or `weakened`), `for`, `fits` and `against`. The answer also has `evidence`
  and `missing`.
* `POST .../hypotheses/evidence` takes `text`, `supports` (`same`, `namesake` or `unresolved`), `strength` and
  `source`.
* `DELETE .../hypotheses/evidence/{evidence_id}` removes a piece of your evidence.

All three are Analyst endpoints, audited as `subject.hypotheses` and `subject.hypothesis_evidence`. The finding
keeps `hypotheses.other`, `hypotheses.evidence` and `hypotheses.last`.

The module is `argus/intel/hypotheses.py`.
