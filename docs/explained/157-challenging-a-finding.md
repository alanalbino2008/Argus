# Challenging a finding

Once an account looks like someone's, it is easy to notice only what fits. **Challenge** (1.161.0) does the
opposite: for one finding about a person, it looks for the evidence that would show the finding is wrong,
and says how to settle it.

## Where to find it

In a case's **People** tab, every finding that is not marked "not theirs" has a **Challenge** button, both
those still to review and those already marked theirs. Challenging one before you decide is the point; so
is going back to the ones decided early. The dialog shows the answer, and the finding then carries a pill
("Challenged: Contradicted", "Weak basis" or "Holds up") with when and by whom. The answer is kept as a case
note unless you untick it.

**Withdraw attribution** now shows on every finding marked theirs, including those confirmed before 1.156.0
(the server has accepted those since 1.157.0).

## What it checks

`argus/intel/disconfirm.py`, `challenge`:

1. **What it rests on, without itself.** A finding marked theirs has been added to the known details, so it
   would match itself ("this profile links to the other one"). It is scored again with itself taken out of
   the known details, and against the *other* confirmed findings only (shared picture, links, hours of
   activity). What is left is what it really rests on.
2. **What contradicts it:**
   * the known details: a different town, year of birth or time zone, a different name, posting at other hours;
   * every other confirmed finding: a different town, year of birth (more than a year apart) or time zone
     (three hours or more apart), naming which finding disagrees;
   * its own timeline: an account dated **before its platform opened** (Facebook 2004, X 2006, Instagram 2010,
     TikTok 2016...) is wrong data; one opened when someone of the known year of birth was **under 13** is
     doubtful.
3. **How thin it is:**
   * resting on **the name alone** (many people share a name) or **the username alone** (different people
     use the same username), or on **nothing** beyond the search that found it;
   * **found by guessing** (a likely address or handle), not seen next to the person;
   * the **same reasons were judged not enough** for another finding, marked not theirs: the bar is not
     being applied evenly.
4. **Namesakes** (optional, accounts only, one web search): `site:github.com "Jane Doe"` counts the other
   accounts on the same site under the same name. Three or more make a name match there close to meaningless.

The answer:

| Answer | Meaning |
|---|---|
| **Contradicted** | Something in the evidence conflicts with it. Resolve that before relying on it. |
| **Weak basis** | Nothing conflicts, but what links it to the person is thin. |
| **Holds up** | No conflict found, and more than one independent reason links it. |

It also lists **what was checked** (so "nothing against it" is visible as a search, not a silence) and
**tests that would settle it**, by kind of finding: for an account, a detail only the person would know, the
profile picture against a known photo, the earliest archived copy; for a username, the same username where it
clearly belongs to someone else; for an email, the names in its breach records; for a register record, the
date of birth and address rather than the name; for a page, the passage itself and its citations.

"Holds up" is not proof. It means the checks Argus can run found nothing against it.

**API.** `POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/challenge` with `namesakes`
and `save`. The answer has `verdict`, `summary`, `rests_on`, `basis` (`independent`, `name`, `username` or
`none`), `against` (each with `check` and `detail`), `weak`, `checked`, `tests`, `namesakes`,
`score_without_it` and, when kept, `item_id`. The finding's `challenge` field keeps the latest answer.
404 for an unknown finding, 409 for one marked not theirs or when namesakes need a search engine key, 422 for
namesakes on a finding that is not an account, 429 over 10 a minute. Recorded in the audit log
(`subject.challenge`).
