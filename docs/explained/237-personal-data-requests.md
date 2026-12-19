# Personal-data requests, records of processing and impact assessments

Investigating people means holding information about them, and data-protection law gives those people rights over
it. From 1.242.0, Argus helps an organisation meet three obligations that were manual before: answering a person's
request for their data (or its erasure), keeping a record of what it processes, and assessing the impact of an
investigation before it goes further.

## Personal-data requests

Under the UK and EU GDPR, anyone can ask an organisation for a copy of the personal data it holds about them (an
**access** request) and, in some cases, for it to be **erased**. The organisation normally has a month to answer.
Investigators often have grounds to refuse or limit either (the journalism exemption, crime prevention, legal
claims); that decision stays with the organisation. What Argus does is make the answer complete and the action safe.

Administrators record a request in Settings → **Personal-data requests**: a reference, whether it is for access or
erasure, when it was received, and what identifies the person (names, email addresses, phone numbers, usernames,
wallets). Argus then searches the whole workspace:

- the **people researched in cases**, by what is known about them;
- the **things in cases**: entities (an email address added as an item, an account confirmed as theirs) and notes
  or events that mention them;
- **preserved evidence** and **comments** that mention them;
- **scans** whose target is them, and scans that found their identifiers, through the knowledge graph's keyed
  lookups (any spelling: `+44 20 7946 0000` and `020 7946 0000` are one number);
- the **knowledge graph** itself: every claim about their identifiers.

A match on a name alone is marked: two people can share a name, so each needs checking.

**Restricted cases stay need-to-know.** If a restricted case the administrator isn't on holds matches, the request
shows the case's id, its owner and how many matches, never its title or what was found, so the administrator knows
to ask the owner. Break-glass doesn't change this.

Each request shows when it is due and turns **overdue** when the month has passed with it still open.

### Answering an access request

**Export what you hold** downloads one JSON file with everything the administrator may see: the person records (with
what was known and found), the case items and evidence that mention them, comments, the scans, and the knowledge
graph's claims (which source found which identifier, when). It also lists any restricted cases left out. Review it
before sending: it can contain other people's data, and exemptions may apply.

### Erasure

For an erasure request, **See what erasing would do** lists, before anything is deleted:

- **Deleted**: what is plainly *about* the person: their person records in cases, entities confirmed as theirs or
  matching their identifiers, scans whose target is them, their identifiers in other scans' graphs (the rest of
  those scans stays), and the knowledge graph's claims about their identifiers.
- **Left for you**: what only *mentions* them: notes, comments, evidence, and anything matched on a name alone.
  Cutting a name out of a note automatically could destroy records about other people, so these are listed for a
  person to deal with.
- **Kept**: anything in a case on **legal hold**, and anything in a restricted case the administrator isn't on, with
  the reason.

**Erase…** then does it, checking each legal hold and case again as it goes. A workspace can require a second
administrator's approval (Two-person approval → **Erase a person's data for a personal-data request**). Afterwards the
request keeps only how many identifiers of each kind it had: keeping the details of someone whose data was just erased
would undo it.

A request can be marked answered, refused (with the exemption recorded in the note) or closed, and its record deleted
once it has been dealt with. Every search, export and erasure is in the audit log by the request's id, with counts,
never with the person's details.

## Records of processing

Article 30 of the GDPR asks every controller to keep a record of its processing. **Records of processing** in the
same card downloads it (CSV for a spreadsheet register, or JSON), generated from the workspace as it is now:

- the activities, by lawful basis: how many cases, how many open, people researched, restricted, on hold;
- the categories of personal data (from what the person searches and scans hold);
- the sources searched, whether each needs a key, and whether it contacts the target itself;
- the recipients (notification channels, audit streams to a SIEM) and transfers (data sources, the AI provider when
  the workspace uses AI analysis);
- the retention periods, and that legal holds override them;
- the security measures: whether case data and secrets are encrypted at rest, the audit log, two-person approvals, the case policy, break-glass, the
  network allowlist.

It holds counts and categories, never anyone's name, a target or a case title. Spreadsheet cells can't run as
formulas (a workspace called `=HYPERLINK(…)` is written as text).

## A draft impact assessment for a case

Article 35 asks for a data protection impact assessment (DPIA) before processing likely to put people at high risk.
Europe's regulators list nine criteria; meeting two or more usually means a DPIA is needed. A case's **More → Impact
assessment** downloads a draft (Markdown) that:

- answers each criterion from what the case shows: people scored against candidates (evaluation), watches
  (systematic monitoring), breach or commercial people-data sources (sensitive data), how many people (scale), how
  many sources (combining datasets), people marked protected (vulnerable people), the AI analyst (innovative
  technology); automated decisions are "no", because an analyst confirms every finding;
- marks what it can't know as **unknown** (whether the people are vulnerable, whether the outcome could deny someone a
  service);
- says whether a DPIA is likely needed, possibly needed (answer the unknowns), or unlikely;
- drafts the description (purpose, authorisation, lawful basis, scale), the necessity and proportionality questions,
  and the measures Argus already applies.

It decides nothing: it is a starting point for the analyst and the data-protection officer to complete and sign off.

## For API clients

- `POST /api/privacy/requests` (`kind`: `access` or `erasure`, `label`, `identifiers`: `names`, `emails`, `phones`,
  `usernames`, `wallets`, optional `received_at` and `note`) records a request and returns what was found;
  `GET /api/privacy/requests` lists them (without identifiers); `GET /api/privacy/requests/{id}` searches again;
  `PATCH` sets `status` (`open`, `answered`, `refused`, `closed`) or `note`; `DELETE` removes a dealt-with request.
- `GET /api/privacy/requests/{id}/export` downloads the access bundle (`argus-personal-data/1`).
- `GET /api/privacy/requests/{id}/erasure` is the plan; `POST /api/privacy/requests/{id}/erase` does it (approval
  action `privacy.erase`).
- `GET /api/privacy/ropa?format=json|csv` (administrators).
- `GET /api/cases/{id}/dpia?format=json|md` (anyone who can open the case).
- Audit actions: `privacy.request`, `privacy.search`, `privacy.export`, `privacy.erase`, `privacy.request_update`,
  `privacy.request_delete`, `privacy.ropa`.

The security review is in [docs/security-reviews/242-personal-data-requests.md](../security-reviews/242-personal-data-requests.md).
