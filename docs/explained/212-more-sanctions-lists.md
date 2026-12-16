# Four more sanctions lists: the EU, Canada, Switzerland and Australia

Argus has screened people and companies against sanctions lists since early on: the US (OFAC), the UK and the
UN. Those three miss a lot. The EU, Canada, Switzerland and Australia each run their own regimes and list people
the others don't, and a check that only covers the US, UK and UN can come back clean when the person is listed
in Brussels or Bern.

1.217.0 adds those four lists. It is the next part of Argus 2.0's Phase 2, collection we run ourselves (after the
[Certificate Transparency follower](209-ct-follower.md), the [DNS history](210-dns-history.md) and the
[Argus Index](211-argus-index.md)). They come straight from each government's own file, free, with no paid
middleman.

## The lists

| List | Publisher | Format | Size (Dec 2026) | Licence |
|---|---|---|---|---|
| EU Consolidated List | European Commission (Financial Sanctions Files) | XML | about 8,000 entries, 32 MB | Reuse authorised with the source acknowledged (Decision 2011/833/EU) |
| Canada Consolidated Autonomous Sanctions List | Global Affairs Canada | XML | about 5,100 entries, 3 MB | Open Government Licence - Canada |
| Swiss Sanctions List (SECO) | State Secretariat for Economic Affairs, Switzerland | XML | about 9,000 active entries, 47 MB | Published for public use (see the publisher's terms) |
| Australia Consolidated List (DFAT) | Department of Foreign Affairs and Trade | Excel | | CC BY 4.0 |

Like the US, UK and UN lists, they are downloaded once a day, kept in memory and matched by name. Each one is
loaded on its own: one that is down or changes its format never stops the others.

## What is read from each

- **EU**: every name the entry is known by (the English spelling first, with other languages and scripts as
  aliases), the regulation it is listed under, date of birth and citizenship.
- **Canada**: people, entities and their aliases, the regulation and schedule they are listed under, and the
  date of birth. Ships on the list are left out: they are vessels, not people or companies.
- **Switzerland**: people, organisations and other targets with their names in Latin script, the sanctions
  programme (Belarus, Russia, and so on), date of birth and nationality. SECO's file keeps everyone ever listed
  with a history of changes; anyone whose latest change is being **taken off the list** is left out.
- **Australia**: one row per name in DFAT's workbook, with the aliases grouped under the main name (DFAT numbers
  them 12, 12a, 12b), the type, date of birth, citizenship and the sanctions regime. The workbook is read
  directly, with no spreadsheet library.

As before, a similar name is not the same person: Argus shows when the date of birth or nationality on the list
differs from what is known about the person.

## Credit

Each match now carries where it came from: the list links to the publisher's page, with the publisher and the
licence under it ("Data: European Commission (Financial Sanctions Files), Reuse authorised, source acknowledged
(Decision 2011/833/EU)").
The same three fields (`publisher`, `licence`, `source_url`) are in the module's results, in the dossier and in
the list status, for every list including the older three.

## Settings

| Setting | Default |
|---|---|
| `ARGUS_EU_SANCTIONS_URL` | the EU's public download link |
| `ARGUS_CANADA_SANCTIONS_URL` | Global Affairs Canada's `sema-lmes.xml` |
| `ARGUS_SWISS_SANCTIONS_URL` | SECO's full XML list |
| `ARGUS_AUSTRALIA_SANCTIONS_URL` | DFAT's `regulation8_consolidated.xlsx` |

An empty value turns that list off. For servers without internet access, `ARGUS_SANCTIONS_FILE` (a folder of
saved copies) now also reads `eu-sanctions.xml`, `sema-lmes.xml`, `swiss-sanctions.xml` and
`regulation8_consolidated.xlsx`. In that mode a list whose file isn't in the folder shows as off.

DFAT's site refused our test downloads (it closed the connection). We didn't try to get around that: Argus asks
for the file at its official address like any browser would, and if the site refuses your server too, save the
workbook by hand into the folder.

## Limits

- Matching is by name, as for the other lists. It does not read addresses, passport numbers or other identifiers
  yet.
- The Swiss file is large (about 50 MB, 1.5 seconds to read). All seven lists together hold about 40,000 entries
  in memory.
- The Swiss list's names in other scripts (Cyrillic, Arabic) are not read; the Latin spellings are.

## Code

- `argus/intel/watchlists.py`: `LISTS` (publisher, licence and page of each list), `parse_eu`, `parse_canada`,
  `parse_swiss` and `parse_australia`, and the loading.
- `argus/web/js/views/graphview.js`: the credit under each match.
- `tests/test_more_sanctions.py`, with sample entries cut from the official files in `tests/data/sanctions/`.
