# 135. Learning from confirmed sources

When you confirm that an account belongs to the person you're researching (**Theirs**), Argus reads
what it says about them, suggests those details for you to add, scores what else it finds against
them, and searches from them. This page covers what 1.135.0 adds to
[111](111-learning-from-confirmed-accounts.md): jobs and schools, Claude reading an account, and a
record of everything learned that you can undo.

There is no hidden model that "learns" behind the scenes. Argus pulls facts out of an account, by its
own rules or with Claude's help, shows each one to you with its source, and uses it only once you
have ticked it.

## Jobs and schools

The known details now include **Schools and universities** and **Past employers** (in *Edit known
details*, and suggested from confirmed accounts):

* a LinkedIn profile's past positions suggest past employers. The current job is the employer, as
  before;
* its education suggests schools and universities;
* a candidate that names a known school or past employer, in its bio, jobs or education, scores
  higher ("names a known school (University of Leeds)").

They are **not searched on their own**. A school or a company has thousands of people, so they only
help judge what other searches find.

## Read with Claude

On an account you confirmed, **Read with Claude** sends the text Argus saved from it (name, bio,
location, jobs, education, links, and a public email or phone number) to Claude. Claude lists what it
states about the person: other names, their town, their employer, past employers, schools, websites,
other accounts, usernames, and public contact details.

* **Every fact must quote the account word for word, with the value inside the quote.** Argus checks
  each quote against the text it sent and drops any that don't match, so Claude cannot add something
  the account doesn't say. The number dropped is shown.
* Claude is told to leave out facts about other people (friends, family, colleagues) and anything
  about health, sexuality, religion, ethnicity or politics, and never to guess (a place visited is not
  where someone lives).
* What survives joins **Found on confirmed accounts** with a *Read by Claude* label and the quote.
  Nothing is added until you tick it.
* It needs the AI analyst: your own Claude key, or Argus Connect credits (5 per account). You confirm
  before anything is sent. Each reading is audited (`subject.read_account`), with how much was sent,
  what was found and what was dropped.

## What Argus learned

The person's card has **What Argus learned**: every detail added from a confirmed account, with:

* what it is and its value;
* how it was found: *Found by Argus* (its own rules), *Read by Claude*, or *On confirming* (the
  profile picture, the time zone the account is active in, the year of birth on a record);
* why, and which account it came from;
* who added it and when.

**Forget** takes a detail back out of the known details. Candidates are scored again without it, and
it is not suggested again. Searches already made from it are not undone: reject the candidates they
found if they are wrong. Forgetting is audited (`subject.forget`).

If you remove a learned detail by editing the known details by hand, it leaves the list too.

## API

* `POST /api/cases/{case}/subjects/{id}/candidates/{candidate}/read` with `{"ai_acknowledged": true}`.
  It answers with the person, plus `read: {found, dropped, credits, model}`. Returns 409 for an
  account not confirmed, 428 without the acknowledgement, and 503 when the AI analyst isn't set up.
* `POST /api/cases/{case}/subjects/{id}/learned/forget` with `{"ids": [...]}`.
* The person's `learned` lists the entries. `known.schools` and `known.past_employers` hold the new
  details.
