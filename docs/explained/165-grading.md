# Grading findings: how reliable the source, how credible the finding

Intelligence reports grade every piece of information on two separate scales, the Admiralty (NATO) system.
From 1.169.0, Argus grades every finding marked theirs the same way, and reports show the grade.

| Source reliability | | Credibility that it is theirs | |
|---|---|---|---|
| **A** | Completely reliable | **1** | Confirmed by other sources |
| **B** | Usually reliable | **2** | Probably true |
| **C** | Fairly reliable | **3** | Possibly true |
| **D** | Not usually reliable | **4** | Doubtful |
| **E** | Unreliable | **5** | Improbable |
| **F** | Reliability cannot be judged | **6** | Truth cannot be judged |

The two are kept apart because they answer different questions. An official register is a reliable source,
but the entry may belong to a namesake (**B5**). A breach dump is an unreliable source, but a record in it
that carries the person's known phone number is still borne out (**D1**). The code puts them together: **B2**.

## What Argus suggests

**The source**, from where the finding came from:

| Where it came from | Suggested |
|---|---|
| An official register or public record (professional registers, company registers, court records, insolvency notices) | B |
| An archived copy | B: a faithful record of what the page showed, not of whether it was true |
| A news report | C |
| An account (the owner says what they choose) | C |
| A domain registration (details given by the registrant) | C |
| A data breach (often stale or mixed up between people) | D |
| A web page found by searching | D |
| Anything else | F |

A is never suggested: only an analyst can say a source is completely reliable.

**The credibility** comes from weighing the finding against the competing possibilities (Same person?):

| The weighing | Suggested |
|---|---|
| It points to them, with strong evidence from two or more independent sources and nothing against (from 1.170.0: the finding itself and their own pages count as one source) | 1 |
| It points to them | 2 |
| Can't be told from a namesake, nothing against | 3 |
| Can't be told from a namesake, and something points against it | 4 |
| It points to a namesake | 5 |
| No evidence either way | 6 |

## The analyst's grade

**Grade** on a finding marked theirs (People tab) shows the grade, why Argus suggests it, and lets an analyst set
their own with a reason (at least 10 characters). The analyst's grade is what the person panel and the report
show; Argus's suggestion is kept beside it, and **Use Argus's suggestion** goes back to it. Every change is
audited.

**Ready to rely on?** warns when an analyst graded a finding the case relies on as doubtful, improbable or
impossible to judge (4, 5 or 6).

## Grading your own evidence

When you add evidence of your own under **Same person?**, you can give its source a reliability letter.
Evidence from a source graded D or E counts for one step less (strong counts as moderate, moderate as weak),
so a rumour can't settle a finding on its own.

## In the report

Each finding marked theirs has a **Grade** column: the code, what it means, whether Argus suggested it or who
set it, and their reason. A key to the codes is printed above the people.

## API

* `GET /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading` (Viewer): `code`,
  `reliability`, `credibility`, their labels, `set_by` (`Argus` or the analyst), `why`, `suggested` (with
  `why_reliability` and `why_credibility`) and the `scales`.
* `PUT` the same path (Analyst), with `reliability` (A to F), `credibility` (1 to 6) and `why`: sets the
  analyst's grade. `DELETE` goes back to Argus's suggestion.
* Each finding marked theirs in a person's details carries `graded`, in the same shape.
* `POST .../hypotheses/evidence` takes an optional `reliability` (A to F).

Audit action: `subject.grading`.

The module is `argus/intel/grading.py`, built on the competing hypotheses (`argus/intel/hypotheses.py`).
