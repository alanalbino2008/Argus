# Ready to rely on? One check before a report or closing a case

Earlier releases each answer one question about a finding:

* **Check coverage**: what was searched, and the gap it leaves.
* **Same person?**: whether the finding is the person's or a namesake's.
* **Second review**: whether another analyst agrees.

**Ready to rely on?** (1.167.0) puts the answers together for the whole case, so that nothing is relied on by
accident when a report goes out or the case is closed.

## What it checks

**Must be cleared**: the case relies on something it shouldn't yet.

| Check | Fix |
|---|---|
| A consequential finding still awaiting a second analyst | Another analyst reviews it |
| A finding disputed on review but still marked theirs | A third analyst settles it, or the analyst who marked it withdraws it |
| A finding overturned on review but still marked theirs | Withdraw the attribution |
| Evidence whose fingerprints no longer match (a file changed, a custody entry was altered) | Find out what changed it; capture the source again |

**A reader should know**: the case can rely on it, but a reader should be told.

| Check | Fix |
|---|---|
| A finding marked theirs whose page was never preserved (or whose capture failed) | Capture the page |
| A finding whose evidence changed after it was reviewed | Ask for a new review if the change matters |
| A finding the evidence doesn't show to be theirs, never reviewed (marked before reviews existed) | Weigh it and ask for a review |
| A coverage check that left a gap | Look where the check suggests: a gap is not a negative finding |
| A coverage source that didn't answer | Run the check again |
| Likely candidates still to review | Mark each theirs or not theirs |

A detail typed in as known (not found and attributed) isn't checked.

The case is **ready** when nothing must be cleared.

## Where it shows

* **Case → More → Ready to rely on?**: the result, with a button for each fix (open the review, capture the
  page, check coverage).
* **Closing a case**: a case that is ready closes as before. One that isn't shows the check, and closes only
  with a reason, such as "The client withdrew the instruction; no report goes out". The reason is kept as a
  case note ("Closed before it was ready"), recorded in the audit log (`case.close_unready`) and stated in the
  report.
* **Case report**: a *Ready to rely on?* section at the top gives the result, what wasn't cleared, and what a
  reader should know. The audit record of the report includes whether the case was ready.

## API

* `GET /api/cases/{case_id}/readiness` (Viewer): `ready`, `blocking`, `warnings`, `relied_on`, `summary`,
  `issues` (each with `key`, `severity`, `text`, `fix`, `action` and where it is: `subject`, `candidate`,
  `url`, `item` or `evidence`), and `closed_before_ready` (who, when and why, if it was).
* `PATCH /api/cases/{case_id}` with `"status": "closed"`: answers 409 with the readiness in
  `detail.readiness` when the case isn't ready, unless `close_reason` (at least 10 characters) is given.

The module is `argus/intel/readiness.py`. It reaches nothing on the network. Each run re-hashes the case's
evidence, as the report does.
