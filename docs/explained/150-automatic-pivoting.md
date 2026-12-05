# Searching what confirmed items show, automatically

When you confirm a candidate, Argus already searches what the candidate *is*: confirm an email address,
a username, a profile or a phone number and it becomes a known detail and is searched at once. But a
confirmed item often *shows* more: an Instagram profile lists an email address and a phone number in its
bio, a GitHub account links a website, a personal page names another account. Until now those waited as
suggestions ("Shown on a confirmed item") for you to tick ([135](135-learning-from-confirmed-sources.md),
[145](145-learning-from-your-own-accounts.md)).

## The option

**Search what confirmed items show, automatically** (in the person search's options, and in the
options shown before a search starts). Off by default. When it is on and you confirm a candidate:

* the **email addresses, phone numbers, usernames and profiles** it shows are added to the known details
  straight away and searched, with no tick needed;
* at most **five** per confirmation (emails first, then phones, usernames, profiles), so one busy page
  can't flood the search;
* **websites** still wait for a tick: searching a website visits it, and that should be your choice;
* **background details** (names, town, employer, school) still wait too: they change how candidates are
  scored rather than adding a search, and a wrong one would skew every score.

Each one added this way is listed in *What Argus learned* marked **Added automatically**, with the item
it came from. One click (*Forget*) takes a wrong one back out, as for anything learned.

## Why it is off by default

Confirming means "this is the person". It doesn't mean everything on the page is theirs: a profile's
bio can list a manager's email address, an agency's phone number or a friend's account. Searching those
costs searches and can pull in someone else. Investigators who check what they confirm carefully save a
click per detail with it on; anyone else is better off ticking.

## Records

The confirmation's audit entry (`subject.confirm`) says how many details were added automatically
(`auto_added`), and each learned detail records `via: "auto"`.
