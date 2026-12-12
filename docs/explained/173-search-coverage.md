# What has been searched, and what is missing

A person search is only as good as what it starts from. With a name and one email address, Argus searches
those two. The username they have used since school, the Hotmail address from 2004 and the maiden name are
never searched, because nobody thought to enter them. Usually the person, or the client who knows them, has
those details. They just haven't been asked the right question.

From 1.178.0, **What has been searched, and what is missing** (on a person in the People tab, above Graph)
shows three things.

## Each known detail

For every name, username, email address, phone number, account link, website and profile picture:

| Shown | Meaning |
|---|---|
| Searched | Searched with every source set up here, since the last change to what it depends on |
| Search again | Searched before, but a source has been set up since, or the town, employer or schools searched with it changed |
| Not searched yet | Added since the last search |
| *n* of *m* sources set up | The sources that search this kind of detail, and how many of them can run here |
| Found from it | Candidates it turned up: how many are marked theirs, how many are still to review |

A username taken from an account link says which link it came from.

## What isn't known yet

Each kind of detail with nothing known, with the number of sources it would add and what they look for. For
example, a phone number adds the carrier and country, and pages mentioning the number.

**Background** lists the town, employer, schools, past employers, year of birth and known photo. These aren't
searched on their own, but they are searched with the name and usernames, and they score what is found.

Sources that aren't set up here (no key) are named, so an administrator knows what adding a key would bring.

## Details people forget they have

Questions to ask the person, or the client who knows them:

* the first email address they had (school, early Hotmail, Yahoo or AOL, an internet provider's address);
* a school, university or work address;
* names they use in games and on forums (Xbox, PlayStation, Steam, Discord, Reddit);
* handles from accounts they no longer use (MySpace, Bebo, MSN, Skype);
* earlier names, a maiden name, or a name they go by;
* phone numbers they had before;
* a website or blog of theirs, even an old one;
* where they worked before, and the schools they went to;
* the year they were born (asked only while unknown; only used to rule namesakes out).

Several answers to one question can be separated with a semicolon. Each answer is checked like the known
details (a real email address, a username, no one under 18) and added to them. The change is audited
(`subject.answers`). Nothing is searched until you press **Search from what is known**: the new details then
show as not searched yet, and only they are searched.

## API

* `GET /api/cases/{case}/subjects/{person}/coverage`: details, missing, background, prompts, summary and
  unavailable sources. Read only.
* `POST /api/cases/{case}/subjects/{person}/coverage/answers` with `{"answers": [{"field": "emails", "value":
  "…"}]}`: adds them to the known details. 409 when every answer is already known.
