# Is it worth it? Comparing leads from profiles with the person search

Leads from profiles ([166](166-leads.md)) search for the work before the person. Before relying on it more
widely, measure it against the person search on the same cases. From 1.172.0, `argus --compare-leads` does
that, on cases where the person has consented to being used for testing.

## What it measures

For each test case, both methods are counted the same way:

| Measure | What it means |
|---|---|
| Findings | What the method put in front of the analyst |
| Independent | Findings published by someone other than the person: not their accounts or sites, and not a page repeating their profile |
| Verified | Findings the truth file says are theirs |
| Wrong person | Findings attributed to them (marked theirs, or supported by a lead) that the truth file says are someone else's |
| Ruled out | Someone else's findings the analyst set aside: the sorting a method costs |
| Requests | Requests made: each person-search scan's own count, and each lead's |
| Requests per verified | The cost measure. One decisive programme in three requests beats fifty more profiles to sort through |

It also reports **new independently supported findings per case**: those the leads found from an independent
publisher that the person search hadn't found.

**Where "theirs" comes from.** The truth file decides where it says something. Otherwise the analyst's
decision in the case is used: marked theirs or ruled out, or a lead kept as a finding. Anything else is counted
as unknown, never as verified. For a fair comparison, label the findings in the truth file.

## How it runs

* **The person search** isn't run again: the harness reads what it found in the case, what the analyst
  decided, and how many requests its scans made.
* **Leads** are run from the same profiles marked theirs, with any excerpts and answers the analyst gave. Every
  clue is followed, cheapest first (publications, then ORCID, then titles, then websites), and new clues are
  followed too, until the budget is spent (20 requests per case by default).
* Each case goes through its own route, as Argus would. An anonymous case without an anonymous route is
  refused.

**The cassette.** Every request the leads make, and its answer, is kept in a cassette file. Run again with
`--replay`, and the same answers are used instead of the live web. A change to Argus is then measured on the
same pages, not on a web that has moved since. A request that isn't in the cassette is counted as missing and
reported.

## The test cases

A JSON file, one entry per person researched:

```json
{"cases": [{
  "label": "Volunteer A",
  "case_id": "case_…",
  "subject_id": "subj_…",
  "consent": "Signed consent form, 30 Nov 2026, for testing search methods",
  "truth": {
    "theirs": ["https://doi.org/10.1000/…", "https://festival.example/2023/credits"],
    "not_theirs": ["https://github.com/someone-else"]
  }
}]}
```

A template to copy is in [`docs/examples/compare-cases.example.json`](../examples/compare-cases.example.json).
A case without a `consent` note (at least 10 characters) is refused. Use only people who have agreed to be
researched for testing.

## Commands

First run, recording the cassette:

```bash
argus --compare-leads cases.json --cassette leads-cassette.json --compare-out report.md
```

Later runs, on the same pages:

```bash
argus --compare-leads cases.json --cassette leads-cassette.json --replay --compare-out report.md
```

* `--budget N`: requests per case for the leads (default 20).
* `--compare-out FILE`: the report as Markdown, with the full JSON beside it (each lead followed, its
  outcome, record and requests).

The cassette holds the pages read, which can include personal data about the test cases' subjects. Keep it as
you keep the cases themselves, and delete it with them.

The module is `argus/intel/compare.py`.
