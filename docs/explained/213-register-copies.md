# Local copies of open registers

When Argus looks up a company, it asks each register's API: Companies House for the company, its officers and its
owners; GLEIF for the LEI and parent companies; the SEC for US-listed companies. One request at a time, within
each API's rate limit, and nothing at all when the API is down or the server has no key.

The same registers publish **everything** as free bulk files. 1.218.0 imports them into Argus's own database on a
schedule. Scans read the copy first and only go to the API for what the copy doesn't have. It is the next part of
Argus 2.0's Phase 2, collection we run ourselves (after the [CT follower](209-ct-follower.md),
[DNS history](210-dns-history.md), the [Argus Index](211-argus-index.md) and
[more sanctions lists](212-more-sanctions-lists.md)).

## What can be copied

| Setting | Register | File | Size (Dec 2026) | Licence |
|---|---|---|---|---|
| `gleif` | GLEIF LEI records and parent links | Golden copy (CSV), several times a day | 3.5 million LEIs, 490 MB zipped; 500,000 links | CC0 1.0 |
| `companies_house` | Companies House companies | BasicCompanyDataAsOneFile | 5.7 million companies, 470 MB zipped | Open Government Licence v3.0 |
| `psc` | Companies House people with significant control | PSC snapshot, daily | About 16 million entries, 2.7 GB zipped | Open Government Licence v3.0 |
| `sec` | SEC EDGAR company list | company_tickers_exchange.json | About 10,000 companies | Public domain |

Turn them on with `ARGUS_REGISTERS`, for example `ARGUS_REGISTERS=gleif,companies_house,psc`. All are off by
default.

## How imports work

The process that holds the scheduler lease checks every hour. When a register's last import is older than
`ARGUS_REGISTER_REFRESH_DAYS` (7 by default), it finds the latest file on the publisher's page (GLEIF's golden copy
list, Companies House's download pages), downloads it if it is newer than the one already imported, and reads it
row by row, so a 3 GB file never has to fit in memory.

Each record is compared with the copy:

- **added**: a company the last file didn't have;
- **changed**: with every field that changed, before and after (registered office, status, name, SIC codes...);
- **removed**: the file no longer has it (dissolved companies leave Companies House's file). The record is kept,
  marked removed, with its history;
- **restored**: back after being removed.

The first import of a register is the starting point and records no changes. Changes are kept for two years
(`ARGUS_REGISTER_CHANGES_KEEP_DAYS`).

**A file with fewer than half the records of the last one is refused.** A truncated download or a change of format
would otherwise look like millions of companies disappearing. The copy keeps the last good import, and the owner
console shows the refused import with the reason.

A failed download is tried again after six hours. An import interrupted by a restart is started again at the next
pass. The owner's **Import again** button (Owner console → Data sources → Register copies) imports at the next pass
even if the file hasn't changed.

## What scans get

- **Companies House**: a company typed in is found in the copy by its name, in any case, with or without accents
  and legal form ("Acme Widgets Ltd" finds "ACME WIDGETS LIMITED"). Its details (number, status, incorporation,
  registered office, SIC codes, **former names with dates**) come from the copy, and its people with significant
  control from the PSC copy. With both copies loaded, the module works **without a Companies House key**; with a
  key, it still asks the API for officers (not in the bulk files) and for names the copy doesn't have.
- **GLEIF**: the LEI record and its direct and ultimate parents come from the copy: three requests fewer per
  company.
- **SEC**: the company list comes from the copy instead of being downloaded by each server once a day. Filings
  still come from EDGAR.

The company panel shows where the data came from: "From Argus's copy of the register. Data: Companies House bulk
data as of 2026-12-01, Open Government Licence v3.0".

## Measuring the saving

Every lookup is counted in the Prometheus metric `argus_register_lookups_total{register, answered_by}`, where
`answered_by` is `local` or `api`. The share answered locally is how many API calls the copies save. This is the
"cost per search" measure Phase 2 set out to lower, for the free registers.

## API

- `GET /api/v2/registers`: the copies on this server, with publisher, licence, as-of date and record count.
- `GET /api/v2/registers/{register}/records?name=…` or `?id=…`: records in a copy. A company comes with its
  people with significant control, and an LEI with its parent links. `removed=true` includes removed records.
- `GET /api/v2/registers/changes?register=…&id=…&since=…`: what changed between imports. `id` also matches
  records hanging off it (a company's PSCs).

The PSC copy holds personal data that Companies House publishes (names, month and year of birth, nationality,
service addresses). Keeping a copy carries the same data-protection duties as looking it up one person at a time:
turn on only the registers your work needs.

The registers are public data shared by every workspace on the server. Nothing a customer types is stored with
them, so no workspace can see another's searches through them.

## Settings

| Setting | Default | |
|---|---|---|
| `ARGUS_REGISTERS` | "" | Comma-separated: `gleif`, `companies_house`, `psc`, `sec` |
| `ARGUS_REGISTER_REFRESH_DAYS` | 7 | Days between imports |
| `ARGUS_REGISTER_CHANGES_KEEP_DAYS` | 730 | Days changes are kept |
| `ARGUS_REGISTER_DOWNLOAD_DIR` | temp folder | Where downloads wait while imported |
| `ARGUS_REGISTER_MAX_DOWNLOAD_GB` | 20 | Largest file downloaded |
| `ARGUS_REGISTER_FILES` | none | A folder of saved files to import instead (offline installs) |
| `ARGUS_GLEIF_GOLDEN_COPY_URL`, `ARGUS_COMPANIES_HOUSE_DOWNLOAD_URL`, `ARGUS_SEC_TICKERS_URL` | the publishers' | Where to look |

The SEC asks every caller to identify itself, so `sec` needs `ARGUS_SEC_USER_AGENT`, as the EDGAR module does.
Downloads from GLEIF and Companies House identify Argus but carry no contact details.

## Measured

On PostgreSQL 16 on a small cloud machine, 850,000 Companies House companies (one of the seven parts of the full
file) took 100 seconds to import the first time and 80 seconds to compare again; GLEIF's 500,000 parent links took
44 seconds. Reading peaks at about 250 MB of memory. A lookup by name is a single index read (12 ms for a name
shared by five companies).

In the database, expect about **3 GB for GLEIF, 5 GB for Companies House and 10 GB for PSC**, indexes included
(850,000 companies took 720 MB).

## Limits

- Name lookups in the copy are exact after normalising (case, accents, punctuation, legal form). A misspelt name
  falls back to the register's API search, which is fuzzy, when there is a key.
- Officers aren't in Companies House's bulk files, so they still need the API.
- GLEIF's other names and transliterated names are stored but not yet used for lookups.

## Code

- `argus/collect/registers.py`: the parsers, the store (`RegisterStore`), imports, comparison and scheduling.
- `argus/collect/local.py`: what modules use (`ready`, `answered`, `credit`), with no database import.
- `argus/modules/corporate/companies_house.py`, `argus/modules/corporate/registers.py`: copy first, then the API.
- Migration 0063: `register_records`, `register_changes`, `register_imports`.
- `tests/test_register_copies.py`.
