"""A time-window search: what the web said about someone or something between two dates.

Most of an investigation is about a period: what was written about a company the year a contract was
awarded, what a person posted before an account was cleaned up, what a site said before a rebrand. A
time-window search asks every search engine that can limit its results to dates (Brave, Google through
Serper or SerpApi, DuckDuckGo through SerpApi; web or news) for pages dated within the window, and,
for a site, lists the pages the Internet Archive copied from it within the window.

An engine's date filter is the date the engine gives the page, which is usually the date the page says
it was published, and sometimes only the date the engine first found it. So every result is dated again
from what the engine says of it, and marked:

* **inside**: dated within the window;
* **outside**: dated outside it (the engine let it through; treat it with care);
* **undated**: the engine gives no date.

A result that matters is confirmed by reading the page itself (Read a document gives the page's own
dates) or its archived copy from the period.

Dates are typed and shown DD/MM/YYYY; the API and the stored note's data keep them ISO.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from argus.core.dates import dmy, parse_day
from argus.intel import citations, page_history

EARLIEST = date(1991, 8, 6)  # the first web page: nothing on the web is dated before it
MAX_ARCHIVED = 100
_AGO = re.compile(r"(\d+)\s*(minute|min|hour|hr|day|week|month|year)s?\s+ago", re.IGNORECASE)
_STAMP = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[T ]|$)")
_DAYS = {"minute": 0, "min": 0, "hour": 0, "hr": 0, "day": 1, "week": 7, "month": 30, "year": 365}


def window(since: str, until: str, today: date | None = None) -> tuple[date, date]:
    """The window from two typed dates (DD/MM/YYYY, or YYYY-MM-DD). Raises ValueError with what is wrong."""
    today = today or datetime.now(timezone.utc).date()
    try:
        start = parse_day(since)
    except ValueError as exc:
        raise ValueError(f"From: {exc}") from exc
    try:
        end = parse_day(until) if str(until or "").strip() else today
    except ValueError as exc:
        raise ValueError(f"To: {exc}") from exc
    if start > today:
        raise ValueError(f"The window starts in the future ({dmy(start)})")
    if start > end:
        raise ValueError(f"The window starts ({dmy(start)}) after it ends ({dmy(end)})")
    if start < EARLIEST:
        raise ValueError(f"The web has nothing dated before {dmy(EARLIEST)}")
    return start, min(end, today)


def result_date(row: dict[str, Any], today: date) -> tuple[date | None, str]:
    """The date the engine gives a result, and how it said it ("" when it gives none)."""
    for key in ("page_age", "date", "age"):
        text = str(row.get(key) or "").strip()
        if not text:
            continue
        if m := _AGO.search(text):
            return today - timedelta(days=int(m[1]) * _DAYS[m[2].lower()]), text
        if m := _STAMP.match(text):  # "2021-03-03T09:00:00": a date with a time (Brave's page_age)
            try:
                return date(int(m[1]), int(m[2]), int(m[3])), text
            except ValueError:
                pass
        found = citations.dates_in(text)
        if len(found) == 1:
            return next(iter(found)), text
    return None, ""


def dated(results: list[dict[str, Any]], start: date, end: date, today: date) -> list[dict[str, Any]]:
    """Each result with its date and where it falls; those inside the window first, then undated, then outside."""
    out = []
    for r in results:
        day, said = result_date(r, today)
        place = "undated" if day is None else "inside" if start <= day <= end else "outside"
        out.append({"url": r["url"], "title": r.get("title") or "", "description": r.get("description") or "",
                    "source": r.get("source"), "engines": r.get("engines") or [], "date": day.isoformat() if day else None,
                    "date_text": said, "window": place})  # fmt: skip
    order = {"inside": 0, "undated": 1, "outside": 2}
    return sorted(out, key=lambda x: order[x["window"]])  # stable: each group keeps the engines' rank


def counts(results: list[dict[str, Any]]) -> dict[str, int]:
    return {k: sum(r["window"] == k for r in results) for k in ("inside", "undated", "outside")}


# ---------------------------------------------------------------- the archive, for a site
def site(raw: str) -> str:
    """The site (or a part of it) whose archived pages to list: "example.com" or "example.com/news"."""
    url = page_history.clean_url(raw)
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    return f"{(parts.hostname or '').lower()}{path}"


def archive_query(base: str, where: str, start: date, end: date) -> tuple[str, list[tuple[str, str]]]:
    """The Internet Archive's index of the pages under ``where`` copied within the window (one row a page)."""
    return f"{base}/cdx/search/cdx", [
        ("url", f"{where}/*"), ("output", "json"), ("fl", "timestamp,original,statuscode,mimetype,digest"),
        ("from", start.strftime("%Y%m%d")), ("to", end.strftime("%Y%m%d")), ("collapse", "urlkey"),
        ("filter", "statuscode:200"), ("filter", "mimetype:text/html"), ("limit", str(MAX_ARCHIVED)),
    ]  # fmt: skip


def archived(rows: list[list[str]], base: str) -> list[dict[str, Any]]:
    """The archive's rows as pages: each page's address and its first copy within the window."""
    out = []
    for v in page_history.versions(rows, base, "")["versions"]:
        original = v["archive_url"].split("/web/", 1)[1].split("/", 1)[1]
        out.append({"url": original, "date": v["date"], "archive_url": v["archive_url"], "raw_url": v["raw_url"]})
    return out


# ---------------------------------------------------------------- the case note
def as_note(result: dict[str, Any]) -> tuple[str, str]:
    """The search as a case note: what was asked, and what was found, inside the window first."""
    span = f"{dmy(result['since'])} to {dmy(result['until'])}"
    what = "News" if result["news"] else "Web"
    title = f"Time-window search: “{result['query']}”, {span}"[:300] if result["query"] else f"Archived pages: {span}"
    lines = []
    if result["query"]:
        c = result["counts"]
        lines.append(f"{what} search for “{result['query']}”, pages dated {span}: {c['inside']} dated inside the "
                     f"window, {c['undated']} undated, {c['outside']} dated outside it.")  # fmt: skip
        lines.append(f"Engines: {', '.join(result['engines']) or 'none'}.")
        lines += [f"Not asked: {name} ({why})." for name, why in result["skipped"].items()]
        lines.append("")
        for r in result["results"]:
            when = dmy(r["date"]) if r["date"] else "no date"
            lines.append(f"- [{r['window']}, {when}] {r['title'] or r['url']}: {r['url']}")
    if result.get("archive") is not None:
        a = result["archive"]
        lines += ["", f"Pages of {a['site']} the Internet Archive copied {span}: {len(a['pages'])}"
                      f"{' (the first ' + str(MAX_ARCHIVED) + ')' if len(a['pages']) >= MAX_ARCHIVED else ''}."]  # fmt: skip
        lines += [f"- {dmy(p['date'], time=True)} {p['url']}: {p['archive_url']}" for p in a["pages"]]
    lines += ["", "A search engine's date is the date it gives the page, not always when it was written: read "
                  "the page itself (or its archived copy) before relying on it."]  # fmt: skip
    return title, "\n".join(lines)[:8000]
