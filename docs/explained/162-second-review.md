# A second analyst's review, before a finding is relied on

Marking a finding as a person's is one analyst's judgement. Usually that is enough. Some findings matter more:

* a phone number or email that will be used to contact the person. A wrong one contacts someone else;
* an account added to the known details. New searches are made from it, so a mistake spreads to what they find;
* a finding the evidence doesn't yet show to be theirs (the name, town and employer only, which a namesake could
  share).

From 1.166.0, findings like these wait for a **second analyst's review** before the case relies on them.

## Which findings are reviewed

When a finding is marked theirs, Argus works out whether it is consequential, and says why:

| Reason | When |
|---|---|
| A way to reach them | It is an email address or a phone number |
| Searched from | It was added to the known details, and new searches are made from it |
| A contradiction | Something in it contradicts what is known (another year of birth, another town) |
| Namesakes | The challenge found three or more other accounts under the same name |
| Not shown to be theirs | Weighed as on **Same person?**, it isn't shown to be theirs |

Any other finding marked theirs is relied on straight away. Two ways to review more:

* **Ask for a review** on any finding marked theirs.
* Tick **Second review for every finding** in a person's search options. Every finding marked theirs for that
  person then waits for a review.

When a review is awaited and somebody else could give it, the workspace gets an alert, so another analyst can pick it
up. The alert closes when the review is given or the attribution is withdrawn. With nobody else who could review,
there is no alert (2.1.1).

## The rules

* **Not your own.** Whoever marked a finding theirs can't review it. Argus checks this by account, not by name.
* **Blind first.** The reviewer sees the finding and its evidence: its details, what matches and what
  contradicts, the challenge, how it weighs, and what is still missing. They give their own verdict and their
  reasons before they see who marked it or why. So they judge the evidence, not the colleague. The first
  analyst's note is also hidden in the People tab until the review is settled.
* **A verdict needs reasons.** It is one of *It is theirs*, *It is not theirs* or *Can't tell from the evidence*,
  with a sentence on what decided it.
* **Disagreement goes to a third analyst.** If the second analyst doesn't agree, the finding is **disputed**. A
  third analyst, neither of the first two, settles it. Alternatively, the first analyst withdraws the
  attribution.
* **Each verdict is kept.** It is saved as a case note ("Second review: ..."), recorded on the finding's case
  item and in the audit log.
* **Reviews cover the evidence as it stood.** If evidence is added or the finding is challenged afterwards, the
  review says *The evidence changed after the review*, and a new review can be asked for. The previous review is
  kept in its history.

| State | Meaning | Relied on |
|---|---|---|
| Awaiting a second analyst | Marked theirs; consequential | No |
| Agreed by a second analyst | The second analyst says it is theirs | Yes |
| Disputed: awaiting a third analyst | The second analyst says it isn't, or can't tell | No |
| Upheld by a third analyst | The third analyst says it is theirs | Yes |
| Overturned on review | The third analyst says it isn't, or can't tell | No |

## Where to find it

* **People tab**: each finding marked theirs shows its review state. **Review** opens the review (**See the
  review** if you marked it yourself), and **Ask for a review** asks for one.
* **Case → More → Second reviews**: every finding in the case under review, those awaited first, with those you
  can review marked.
* **Case report**: the findings relied on are listed under *Confirmed as theirs*, each with its review. Findings
  awaiting a review, disputed or overturned are listed separately, as not relied on.

## API

* `GET /api/cases/{case_id}/reviews` (Viewer): the case's findings under review, with `awaiting`, `yours` and,
  for each, `state`, `state_label`, `reasons`, `reviews`, `changed`, `can_review` and `why_not`.
* `GET .../subjects/{sid}/candidates/{cid}/review` (Viewer): what a reviewer sees. While the caller can still
  review it, `blind` is true and the first analyst's note (`first`) and other verdicts (`reviews`) are left out.
* `POST .../candidates/{cid}/review` (Analyst): `{"verdict": "theirs" | "not_theirs" | "cannot_tell", "reasons":
  "..."}`. It answers 403 for the analyst who marked it, or one who has already reviewed it.
* `POST .../candidates/{cid}/review/ask` (Analyst): `{"note": "..."}`.
* `PUT .../subjects/{sid}/options` takes `review_all`.

Audit actions: `subject.review` and `subject.review_ask`; `subject.confirm` records whether a review was started.

The module is `argus/intel/review.py`. It reaches nothing on the network.

## Limits

* Who counts as a different analyst is decided by account (a user or an API key). One person with two API keys
  could review their own finding. Give each analyst their own account.
* A workspace with one analyst can't complete a review: its consequential findings stay *awaiting* in the
  report.
* Findings marked theirs before 1.166.0 have no review. Ask for one where it matters.
