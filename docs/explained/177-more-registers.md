# More public registers in the person search

Before 1.182.0 the person search looked a name up in the UK company register (Companies House), the ICIJ
Offshore Leaks, sanctions lists, insolvency notices, court records and professional registers. Three sources
Argus already had for companies now also run for the person's name, and one is new.

## What is searched now

| Source | What it finds for a name | Needs |
|---|---|---|
| **OpenCorporates** | Companies in about 140 national registers where someone of this name is an officer | An OpenCorporates key, or Argus credits |
| **France (SIRENE / RNE)** | French companies where someone of this name is a director or partner; a matching month of birth raises the match | Nothing (free) |
| **SEC insider filings** (new, `sec_insiders`) | US-listed companies where someone of this name filed as an officer, director or 10% owner | `ARGUS_SEC_USER_AGENT` (an organisation name and contact email, which the SEC asks every caller for) |

Each runs once per search, for the name itself (not for names found along the way), because register lookups
can cost credits and a name found two steps away is too uncertain to search registers for.

## SEC insider filings

Anyone who is an officer or director of a US-listed company, or owns more than 10% of it, must report their
holdings to the SEC: **Form 3** when they become an insider, **Form 4** when their holdings change and
**Form 5** once a year. Each form names the person and the company. Argus searches EDGAR's full-text index for
these forms in the person's name and, for each company, shows:

- the company, its SEC number (CIK) and ticker;
- how many filings, the first and the last (so when they were an insider);
- the forms filed;
- the state of the company's business address;
- the person's own SEC filer number, with a link to every filing they made.

EDGAR writes people as "Surname Given"; Argus matches either order and shows the name the usual way round.

## How strong a match is

These are **name matches only**: each company is linked with a "possible" confidence and a note to check it
is the same person. If more than one SEC filer has the name, Argus says so on the person and on each company.
The companies appear on the person's register record, where the known employer, past employers and town are
compared with them like any other record.

## Not covered, and why

- **Charity trustees** (England and Wales): the Charity Commission's register API needs a subscription key per
  organisation and its terms limit reuse. Charity trustees are not searched.
- **Planning applications**: there is no national search. Each council runs its own portal, most without an
  API, so they are not searched.
- **Registers that charge per search** (for example the land registries) are not searched automatically.
