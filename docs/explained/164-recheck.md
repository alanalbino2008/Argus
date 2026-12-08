# Re-checking findings: are they still what was confirmed?

A finding is confirmed as it was on that day. Later, accounts get deleted, renamed or handed to someone else,
and pages get edited. A confirmation that quietly goes stale is worse than none, because the case still relies
on it. From 1.168.0, Argus reads every finding marked theirs again and compares it with what was confirmed.

## How it compares

| The finding | Compared with | Material change |
|---|---|---|
| An account Argus can read (GitHub, GitLab, Reddit, Mastodon, Bluesky, Keybase, Dev.to, Docker Hub, Hacker News) | The details seen when it was confirmed | A new name, profile picture, website, public email or linked accounts: what identifies the owner |
| Any other page | The text of the copy preserved in the case | Mostly different text (under 60% of the preserved text still there), or the person's name no longer on it |

A new bio, town or employer is recorded but is not material, because people move and change jobs. An account
whose details Argus can't read is checked for whether it still exists.

**Gone**: a finding is reported gone only after it is not found twice in a row. After the first miss it shows
*Not found (checked again next time)*, because one miss can be a site refusing automated requests.

## What happens on a change

* **A material change reopens the finding's second review**, with the change as the reason. For example:
  "Re-checked 2026-12-08: Name: "Jane Doe" → "J. Smith"". If a review is already under way, the change is
  added to its reasons. While the review is open, the case doesn't rely on the finding, and **Ready to rely
  on?** lists it as something to clear.
* **The page as it is now is preserved too**, next to the copy taken when it was confirmed.
* **The workspace gets an alert** listing what changed.
* **A change is reported once.** The next re-check compares with what was seen this time, and each change is
  kept in the finding's history.
* **A finding that is gone**:
  * if a copy was preserved, the case relies on that copy;
  * if not, **Ready to rely on?** says nothing in the case shows what the page said, and suggests Page history
    to find an archived copy.

## When it runs

* **Re-check findings** on a person (People tab) runs it now.
* A person's **weekly watch** runs it every week, after searching for new accounts. The watch's last outcome
  shows the result.

Checks go out through the case's route. An anonymous case without an anonymous route isn't checked.

## API

* `POST /api/cases/{case_id}/subjects/{subject_id}/recheck` (Analyst): returns `checked`, `counts` (by
  state), `reopened` (the findings sent back for review), `summary` and `results`. Each result has `state`
  (`unchanged`, `changed`, `missing`, `gone` or `unknown`), `how` (`account`, `exists` or `page`),
  `changes` (each with `text` and `material`), and `detail`.
* Each finding marked theirs carries `recheck`: the last result, its `label`, the `baseline` it is compared
  with next time, and its `history`.

Audit action: `subject.recheck`.

The module is `argus/intel/recheck.py`, built on the account watcher (`argus/intel/account_watch.py`). Up to
25 findings per person are checked each time.
