# The Argus Index: search every page you captured

Argus has preserved web pages as evidence for a long time. Each capture keeps the server's response, a
screenshot, the visible text (`text.txt`) and a web archive (`page.warc`), with fingerprints and a chain of
custody. A capture could only be found by opening its case, though. After a year of work, "which case had that
page mentioning the bank account?" meant opening case after case.

1.216.0 adds the **Argus Index**: every page the workspace has captured, searchable by its words, across
cases. It is the third part of Argus 2.0's Phase 2, collection we run ourselves (after the
[Certificate Transparency follower](209-ct-follower.md) and the [DNS history](210-dns-history.md)).

## Searching

The **Cases** page gets a **Search captured pages** box (and the API has `GET /api/v2/index?q=…`).

- **Words**: `acme wire` finds pages with both words.
- **"Exact phrases"**: `"acme bank"` finds pages with those words next to each other.
- **-Left out**: `acme -refund` leaves out pages that mention refunds.

Words are matched in any case and without accents ("Café" finds "cafe"). They are matched exactly: there is no
stemming, so `wire` doesn't find "wires". Results are ranked by how specific the words are (a rare word counts
for more than a common one) and how often they appear. Each shows its title, address, case, date and the
passage around the first match. `case_id=` searches one case.

Besides web captures, text files people added to a case (plain text, HTML, Markdown, CSV) are indexed too.
Images and PDFs aren't yet.

## History of one address

The same page is often captured more than once: before and after a change, or in different cases. **History of
this address** lists every capture of it, oldest first, and says for each whether the text changed since the
capture before, with the lines added and removed. Addresses are compared in one spelling: `HTTPS://Shop.Example:443/#top`
and `https://shop.example` are the same page. (`GET /api/v2/index/history?url=…`.)

## Export as WARC

**Export as WARC** (analysts and admins) downloads every capture of the address you can see as one WARC file.
WARC is the web archive standard; files can be joined end to end, so the export opens in replay tools such as
ReplayWeb.page and can go to an archive. Each export is recorded in the chain of custody of every capture in it.
(`GET /api/v2/index/export?url=…`.)

## The rules it keeps

- **Need-to-know.** A page in a restricted case shows up only for the people on that case, in search, history
  and export, as it does in the case views.
- **Hidden in the database.** Words and addresses are stored as keyed hashes (HMAC-SHA-256 with the workspace's
  knowledge-graph key), and the text is encrypted like the rest of the evidence. A search hashes its words the
  same way. The tables alone don't say what a workspace captured.
- **On the record.** Argus reading a capture to index it is logged in that capture's chain of custody
  ("indexed").
- **Nothing new is fetched.** The index only reads captures already made.
- **Deleting goes all the way.** Deleting a capture or its case deletes its index entries. A workspace export
  leaves the index out (it is rebuilt from the evidence), and closing a workspace deletes it.

## How it works

The scheduler (the process holding the scheduler lease) indexes captures in the background: 25 at a time,
oldest first, then every 30 seconds for new ones. Turning the index on also indexes every capture made before.

For each capture it keeps the text (up to 500,000 characters) and, for each distinct word, how often it appears.
A search looks up each word's pages, keeps those that have them all (and none of the left-out words), ranks them,
then reads the top 300 to check phrases and cut the passages.

`GET /api/v2/index/status` says whether the index is on and how many captures it has read.

## Turning it on

On by default from Argus 2.0.0 (off before): `ARGUS_PAGE_INDEX=false` (Helm: `pageIndex.enabled`) turns it off. Migration 0062
adds two tables, `index_pages` and `index_terms`.

## Tests

`tests/test_argus_index.py` covers words, queries and addresses; indexing pages and text files (not images);
phrases and left-out words; accents; the custody entry; that the stored words are hashed; that deleting a case
deletes its index; need-to-know in search, history and export; one case only; history with what changed; the WARC
export (and that viewers can't export); and that it is off by default. A browser check covers the Cases page in
both themes and on a phone.
