# Time-window search, and dates as DD/MM/YYYY

Most investigations are about a period: what was written about a company the year it won a contract, what a
person posted before an account was cleaned up, what a site said before a rebrand. **Search a time window**
(1.160.0) asks for what the web (or the news) said **between two dates**. Since the same release, every date
Argus shows or asks for is written **DD/MM/YYYY**.

## Where to find it

In a case: **More case actions → Search a time window**. Give:

* **Search for**: words, a name in quotes (`"John Smith" Acme`), or anything the engines understand, such
  as `site:example.com`. The case's first subject is filled in;
* **From** and **To**, typed DD/MM/YYYY (an empty To means today);
* optionally a **site** (`example.com`, or a part of it such as `example.com/news`) to list the pages of it
  the Internet Archive copied in the window;
* **News only**, to search news rather than the whole web;
* **Keep the results as a note in this case** (on by default).

Each result has **Read** (opens it in Read a document, which preserves it and shows the page's own dates,
see [154](154-reading-documents.md)) and **Capture** (preserves it as evidence). Each archived page can be
captured as it was in the window.

## How it works

**1. Every engine that can keep to dates is asked** (`argus/accounts/web_search.py`, `window`). Each takes
the window in its own form:

| Engine | Through | The window |
|---|---|---|
| Brave (web and news) | Brave Search API | `freshness=2019-01-01to2019-12-31` |
| Google (web and news) | Serper, or SerpApi without a Serper key | `tbs=cdr:1,cd_min:1/1/2019,cd_max:12/31/2019` (Google's own month-first form, sent to Google only) |
| DuckDuckGo | SerpApi | `df=2019-01-01..2019-12-31` |

Bing and Yandex (through SerpApi) have no date range in their search APIs. They are **not asked**, and the
answer says so, because their results could not be kept to the window. The results are merged as in every
web search: one row a page, with the engines that found it.

**2. Every result is dated again** (`argus/intel/time_window.py`, `dated`). An engine's date filter uses the
date the engine gives the page. That is usually the date the page says it was published, but sometimes only
the date the engine first saw it. So Argus reads the date the engine shows for each result ("1 Mar 2019",
"2019-03-01T10:00:00", "3 days ago") and marks the result:

* **inside**: dated within the window (listed first);
* **undated**: the engine gives no date;
* **outside**: dated outside the window although the engine let it through. Treat these with care.

Hover over a result's date to see what the engine said. Before relying on a date, read the page itself:
Read a document shows the page's own published and modified dates.

**3. A site's archived pages** (`archive_query`): the Internet Archive's index of pages under the site,
copied from the first to the last day of the window. Only pages that answered normally and are web pages are
listed, one row for each address at its first copy in the window, up to 100. This needs no search engine key.

**4. The note.** "Time-window search: “…”, 01/01/2019 to 31/12/2019" lists each result with where it falls and
its date, the engines asked and not asked, and the archived pages. The note's data keeps the window in ISO.

Every search goes out through the case's network route (an anonymous case never asks directly), counts
against a limit of 10 a minute for each person, and is recorded in the audit log (`case.window_search`).

## DD/MM/YYYY

* **What you read** is DD/MM/YYYY: a day `01/03/2019`, a month `03/2019` (dates of birth on the register),
  a moment `01/03/2019 14:05`. This covers the browser (`dmy`, `dmyTime`, `formatDate`, `formatDay` in
  `argus/web/js/dom.js`) and what the server writes for people: case notes from the director check,
  citation tracing, reading documents and this search; case and brand reports; the status page; the
  evidence inspector; and the compliance export's header (`argus/core/dates.py`, `dmy`).
* **What you type** is DD/MM/YYYY: in the director check, this search, a remediation task's due date and
  risk-acceptance end date, and the owner console's "paid until". One-digit days and months, and `-` or `.`
  between them, are fine (`1.3.2019`). A date that does not exist (`31/02/2019`) is refused with a message,
  and nothing is ever read month first: `03/01/2019` is 3 January.
* **The API stays ISO 8601** (`2019-03-01`): what it returns, what it stores and what other programs send.
  Endpoints that take a typed date (`date` in the director check, `since` and `until` here) read both forms.
* File names keep ISO dates (`argus-accounts-2026-12-07.csv`), so they sort in order.

**API.** `POST /api/cases/{case_id}/search/window` with `since` (required), `until`, and `query` and/or
`site`, plus `news` and `save`. It answers with the window (ISO), `engines` (results from each),
`skipped` (engines not asked and why), `errors`, `results` (each with `date`, `date_text` and `window`),
`counts`, and `archive` (`site` and `pages`) when a site was given. 409 when no search engine key is set
(for a query) or page history is switched off (for a site); 422 for a wrong date, a window that starts after
it ends or in the future, or nothing to search for; 429 over the limit.
