"""Coverage: what a check actually searched, and the gap it leaves.

"No result" means little until you know what was searched. A search of today's web for who chaired a body
in 2019 can find a current biography and six articles naming the same person. All six may repeat one 2021
announcement, and the body's searchable minutes may begin in 2020. More searches of the current web would
then only repeat the same account. The useful finding is the gap: nothing searched covers 2019. The way to
close it is the body's own record from that year, such as its 2019 annual report or the archived minutes.

A coverage check takes one question: who held a **role** at an **organisation** in a **period** (a year or a
day), optionally with the **person** named so far and the body's **site**. It asks:

* **the current web** and **the news** for the organisation and role, with the person's name when given;
* **the web for pages dated in the period**, on every engine that can limit results to dates;
* **the Internet Archive** for the body's site: its first copy of the home page, and the pages it copied in
  the period (web pages and documents).

For each source the check records what it covers (place, record types, years), whether it answered, failed
or was not asked (and why), how many results it gave, and which years its dated results span. Then:

* **accounts**: results that repeat the same account (shared wording, or the same dated event) are grouped,
  so six articles that copy one announcement count as one account, dated by its earliest copy;
* **the gap**: when nothing found is dated in the period, the check names the stretch from the period to the
  earliest evidence. A gap in the sources is different from a negative finding;
* **where to look next**: the archived pages of the body's own site from the period that look like records
  (minutes, annual reports, board pages), its annual report, minutes and the news of the period. These are
  suggestions; nothing more is fetched until the analyst chooses;
* **reading a passage** (:func:`identifies`): whether the passage names someone in the role, and whether it
  is the person, someone else, or nobody, and whether it gives a date in the period.

All of it is worked out from what the sources return; nothing here reaches the network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Any
from urllib.parse import urlsplit

from argus.accounts.web_search import SERPAPI_ENGINES, _same_page
from argus.core.dates import dmy, parse_day
from argus.intel import citations, time_window
from argus.intel.documents import term_pattern

MAX_RESULTS = 80
MAX_DOCUMENTS = 8
SHINGLE = 6  # words in a row two results must share to count as one account's wording
_WORD = re.compile(r"[^\W_]+(?:['\u2019][^\W_]+)?", re.UNICODE)
_YEAR = re.compile(r"(?<!\d)(19[5-9]\d|20\d\d)(?!\d)")
RECORD_WORDS = re.compile(
    r"minute|agenda|annual[-_ ]?report|annual[-_ ]?review|report[-_ ]and[-_ ]accounts|accounts|board|governance|"
    r"trustee|committee|council|members|who[-_ ]we[-_ ]are|about|team|leadership|chair|director|meeting|papers",
    re.I,
)
DOCUMENT_TYPES = ("application/pdf", "application/msword", "application/vnd.openxmlformats")

# What each source covers. "holds" is what the source can hold; the years its results actually span are worked
# out from the results (``years`` on each source in the answer).
COVERS: dict[str, dict[str, str]] = {
    "brave": {"label": "Brave Search", "where": "worldwide", "records": "web pages online now",
              "holds": "only pages still online; dated when the page or the engine gives a date"},
    "google": {"label": "Google", "where": "worldwide", "records": "web pages online now",
               "holds": "only pages still online; dated when the page or the engine gives a date"},
    "bing": {"label": "Bing", "where": "worldwide", "records": "web pages online now",
             "holds": "only pages still online; it gives few dates"},
    "duckduckgo": {"label": "DuckDuckGo", "where": "worldwide", "records": "web pages online now",
                   "holds": "only pages still online; dated when the page or the engine gives a date"},
    "yandex": {"label": "Yandex", "where": "worldwide, strongest in Russian", "records": "web pages online now",
               "holds": "only pages still online; it gives few dates"},
    "brave news": {"label": "Brave News", "where": "worldwide", "records": "news articles",
                   "holds": "mostly recent news; older articles only while still online"},
    "google news": {"label": "Google News", "where": "worldwide", "records": "news articles",
                    "holds": "mostly recent news; older articles only while still online"},
    "internet archive": {"label": "Internet Archive", "where": "worldwide",
                         "records": "copies of web pages and documents, as they stood when copied",
                         "holds": "from 1996; how far back a site goes depends on when it was first copied"},
}  # fmt: skip
SEARCHES = {"current": "the current web", "news": "the news", "period": "the web, dated in the period",
            "archive": "the body's site, archived"}  # fmt: skip
ROLE_WORDS = {"chair": "chair|chairman|chairwoman|chairperson|chaired", "chief executive": "chief executive|ceo",
              "director": "director", "president": "president", "secretary": "secretary", "treasurer": "treasurer",
              "head": "head", "principal": "principal", "editor": "editor", "mayor": "mayor"}  # fmt: skip
_NOT_NAMES = frozenset(
    [
        "The",
        "A",
        "An",
        "And",
        "Of",
        "For",
        "In",
        "On",
        "At",
        "By",
        "To",
        "With",
        "From",
        "Chair",
        "Chairman",
        "Chairwoman",
        "Chairperson",
        "Board",
        "Trust",
        "Council",
        "Committee",
        "Report",
        "Annual",
        "Meeting",
        "Minutes",
        "Director",
        "Directors",
        "Chief",
        "Executive",
        "Officer",
        "Mr",
        "Mrs",
        "Ms",
        "Dr",
        "Prof",
        "Professor",
        "Sir",
        "Dame",
        "Lord",
        "Lady",
        "Cllr",
        "Councillor",
        "Rev",
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
        "Vice",
        "Deputy",
        "Acting",
        "Interim",
        "Non",
        "Present",
        "Apologies",
        "Item",
        "Agenda",
        "Public",
        "Health",
        "Limited",
        "Ltd",
        "Plc",
        "Group",
        "Society",
        "Association",
        "Foundation",
        "Authority",
        "Agency",
        "Service",
        "Services",
        "Members",
        "Member",
        "Secretary",
        "Treasurer",
        "President",
        "Head",
        "Principal",
        "Editor",
        "Mayor",
    ]
)


class QuestionError(ValueError):
    """The question can't be checked as typed; the message says why."""


@dataclass(frozen=True)
class Question:
    role: str
    organisation: str
    person: str
    start: date
    end: date
    period: str  # "2019", or "01/03/2019"
    site: str  # "example.org" or "example.org/about" ("" when none)

    def as_dict(self) -> dict[str, Any]:
        return {"role": self.role, "organisation": self.organisation, "person": self.person, "period": self.period,
                "since": self.start.isoformat(), "until": self.end.isoformat(), "site": self.site}  # fmt: skip


def _clean(text: str, limit: int) -> str:
    return " ".join(str(text or "").replace('"', " ").split())[:limit]


def question(role: str, organisation: str, when: str, person: str = "", site: str = "",
             today: date | None = None) -> Question:  # fmt: skip
    """The question from what was typed. ``when`` is a year ("2019") or a day (DD/MM/YYYY)."""
    today = today or date.today()
    role, organisation, person = _clean(role, 60).lower(), _clean(organisation, 150), _clean(person, 120)
    if len(role) < 2:
        raise QuestionError("Role: give the role, such as chair or director")
    if len(organisation) < 2:
        raise QuestionError("Organisation: give the organisation's name")
    when = str(when or "").strip()
    if re.fullmatch(r"\d{4}", when):
        start, end, period = date(int(when), 1, 1), date(int(when), 12, 31), when
    else:
        try:
            start = end = parse_day(when)
        except ValueError as exc:
            raise QuestionError(f"When: a year (2019) or a day. {exc}") from exc
        period = dmy(start)
    if start > today:
        raise QuestionError(f"When: {period} is in the future")
    if start < time_window.EARLIEST:
        raise QuestionError(f"When: the web has nothing from before {time_window.EARLIEST.year}")
    try:
        where = time_window.site(site) if site.strip() else ""
    except ValueError as exc:
        raise QuestionError(f"Site: {exc}") from exc
    return Question(role, organisation, person, start, min(end, today), period, where)


def queries(q: Question) -> dict[str, str]:
    """What each search asks. The period search leaves the person out: it asks who held the role then."""
    base = f'"{q.organisation}" {q.role}'
    return {"current": f'{base} "{q.person}"' if q.person else base, "news": f'{base} "{q.person}"' if q.person else base,
            "period": base}  # fmt: skip


# ---------------------------------------------------------------- the sources asked
def source(name: str, search: str, status: str, detail: str = "", results: int = 0) -> dict[str, Any]:
    """One source in one search: what it covers, and how it answered."""
    covers = COVERS.get(name, {"label": name, "where": "", "records": "", "holds": ""})
    return {"name": name, "search": search, "searching": SEARCHES[search], **covers, "status": status,
            "detail": detail, "results": results, "years": None}  # fmt: skip


def not_asked(keys: dict[str, str], serpapi_engines: str, news: bool) -> dict[str, str]:
    """The engines a search could ask with other keys or settings, and why it didn't."""
    if news:
        return (
            {}
            if keys.get("web_search")
            else {"brave news": "no Brave Search key"}
            | ({} if keys.get("serper") or keys.get("serpapi") else {"google news": "no Serper or SerpApi key"})
        )
    out = {} if keys.get("web_search") else {"brave": "no Brave Search key"}
    if not keys.get("serper") and not keys.get("serpapi"):
        out["google"] = "no Serper or SerpApi key"
    wanted = set(re.split(r"[\s,]+", serpapi_engines.lower()))
    for name in SERPAPI_ENGINES[1:]:
        if not keys.get("serpapi"):
            out[name] = "no SerpApi key"
        elif name not in wanted:
            out[name] = "not switched on (SerpApi engines setting)"
    return out


def answered(search: str, found: dict[str, Any] | None, error: str, skipped: dict[str, str],
             missing: dict[str, str]) -> list[dict[str, Any]]:  # fmt: skip
    """The sources of one search: those that answered (with how many results), failed, or were not asked."""
    out = []
    found = found or {}
    for name, count in (found.get("engines") or {}).items():
        out.append(source(name, search, "answered" if count else "no_results", "", count))
    for name, why in (found.get("errors") or {}).items():
        out.append(source(name, search, "failed", why))
    if error:  # every engine failed: the one reason given for all
        out.append(source("web search", search, "failed", error))
    out += [source(name, search, "not_asked", why) for name, why in {**skipped, **missing}.items()]
    return out


# ---------------------------------------------------------------- the results
def _words(text: str) -> list[str]:
    return [w.lower() for w in _WORD.findall(text)]


def _shingles(text: str) -> set[tuple[str, ...]]:
    words = _words(text)
    return {tuple(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def names_person(text: str, person: str) -> bool:
    pattern = term_pattern(person) if person else None
    return bool(pattern and pattern.search(text))


def combine(found: dict[str, list[dict[str, Any]]], q: Question, today: date) -> list[dict[str, Any]]:
    """Every search's results as one list (a page found by several searches appears once), each dated and
    marked: the date its engine gives it, the years it mentions, whether it names the person, and whether it
    is about the period (dated in it, or mentioning a year in it)."""
    merged: dict[str, dict[str, Any]] = {}
    for search, rows in found.items():
        for row in rows:
            key = _same_page(row["url"])
            if key in merged:
                seen = merged[key]
                seen["searches"] = [*seen["searches"], search] if search not in seen["searches"] else seen["searches"]
                seen["engines"] = list(dict.fromkeys([*seen["engines"], *(row.get("engines") or [])]))
                continue
            day, said = time_window.result_date(row, today)
            text = f"{row.get('title') or ''} {row.get('description') or ''}"
            years = sorted({int(y) for y in _YEAR.findall(text) if int(y) <= today.year})
            place = "undated" if day is None else "before" if day < q.start else "after" if day > q.end else "inside"
            merged[key] = {
                "url": row["url"], "title": str(row.get("title") or "")[:300],
                "description": str(row.get("description") or "")[:600], "engines": list(row.get("engines") or []),
                "searches": [search], "date": day.isoformat() if day else None, "date_text": said, "period": place,
                "years": years, "names_person": names_person(text, q.person),
                "about_period": place == "inside" or any(q.start.year <= y <= q.end.year for y in years),
            }  # fmt: skip
    return list(merged.values())[:MAX_RESULTS]


def _events(text: str) -> set[date]:
    """Full dates a result reports: two results reporting the same event on the same day are one account."""
    return citations.dates_in(text)


def accounts(results: list[dict[str, Any]], q: Question) -> list[dict[str, Any]]:
    """Group the results that repeat one account: shared wording (six words in a row) or the same dated
    event (the same full date and the person's name). Each account is dated by its earliest copy."""
    n = len(results)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    texts = [f"{r['title']} {r['description']}" for r in results]
    shingles = [_shingles(t) for t in texts]
    events = [_events(t) if r["names_person"] or not q.person else set() for r, t in zip(results, texts, strict=True)]
    for i in range(n):
        for j in range(i + 1, n):
            if shingles[i] & shingles[j] or events[i] & events[j]:
                parent[find(j)] = find(i)
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    out = []
    for members in groups.values():
        rows = [results[i] for i in members]
        dates = sorted(r["date"] for r in rows if r["date"])
        reported = sorted(d for i in members for d in events[i])
        earliest = dates[0] if dates else (reported[0].isoformat() if reported else None)
        first = next((r for r in rows if r["date"] == earliest), rows[0])
        out.append({"id": "", "size": len(rows), "urls": [r["url"] for r in rows], "first": first["url"],
                    "title": first["title"], "date": earliest, "names_person": any(r["names_person"] for r in rows),
                    "about_period": any(r["about_period"] for r in rows)})  # fmt: skip
    out.sort(key=lambda a: (-a["size"], a["date"] or "9999"))
    for k, a in enumerate(out, start=1):
        a["id"] = f"A{k}"
        for url in a["urls"]:
            next(r for r in results if r["url"] == url)["account"] = a["id"]
    return out


def years_seen(sources: list[dict[str, Any]], results: list[dict[str, Any]]) -> None:
    """Each source's span of dated results (first and last year), in place."""
    for s in sources:
        if s["name"] == "internet archive":
            continue
        dated = [int(r["date"][:4]) for r in results if r["date"] and s["search"] in r["searches"]
                 and s["name"] in r["engines"]]  # fmt: skip
        s["years"] = [min(dated), max(dated)] if dated else None


# ---------------------------------------------------------------- the archive
def archive_queries(base: str, q: Question) -> dict[str, tuple[str, list[tuple[str, str]]]]:
    """Two questions for the Internet Archive's index: its first copy of the site's home page, and every page or
    document of the site it copied in the period (one row each)."""
    endpoint = f"{base}/cdx/search/cdx"
    host = q.site.split("/", 1)[0]
    return {
        "first": (endpoint, [("url", host), ("output", "json"), ("fl", "timestamp,original,statuscode,mimetype,digest"),
                             ("filter", "statuscode:200"), ("limit", "1")]),
        "period": (endpoint, [("url", f"{q.site}/*"), ("output", "json"),
                              ("fl", "timestamp,original,statuscode,mimetype,digest"),
                              ("from", q.start.strftime("%Y%m%d")), ("to", q.end.strftime("%Y%m%d")),
                              ("collapse", "urlkey"), ("filter", "statuscode:200"), ("limit", "300")]),
    }  # fmt: skip


def archive(first_rows: list[list[str]], period_rows: list[list[str]], base: str, q: Question) -> dict[str, Any]:
    """What the archive holds: when its copies of the site begin, how many pages it copied in the period, and
    those that look like the body's records (minutes, reports, board pages, documents)."""
    first = time_window.archived(first_rows, base)
    pages = time_window.archived(period_rows, base)
    types = {}
    for row in period_rows[1:] if len(period_rows) > 1 else []:
        if len(row) >= 4:
            types[row[1]] = row[3]
    records = []
    for p in pages:
        kind = types.get(p["url"], "")
        is_doc = kind.startswith(DOCUMENT_TYPES) or p["url"].lower().split("?")[0].endswith((".pdf", ".doc", ".docx"))
        path = urlsplit(p["url"]).path
        if is_doc or RECORD_WORDS.search(path):
            records.append({**p, "document": is_doc})
    records.sort(
        key=lambda p: (not p["document"], not re.search(r"minute|annual|report|board|governance", p["url"], re.I))
    )
    return {"site": q.site, "first": first[0]["date"] if first else None, "pages": len(pages),
            "records": records[:MAX_DOCUMENTS], "browse": f"{base}/web/{q.start.year}*/{q.site}*"}  # fmt: skip


# ---------------------------------------------------------------- what it adds up to
def gap(q: Question, results: list[dict[str, Any]], held: dict[str, Any] | None) -> dict[str, Any] | None:
    """The stretch the sources don't reach: from the period to the earliest evidence, when nothing is dated
    in the period. None when something is."""
    inside = [r for r in results if r["period"] == "inside"]
    if inside or (held and held["pages"]):
        return None
    later = sorted(r["date"] for r in results if r["date"] and r["period"] == "after")
    begins = []
    if later:
        begins.append(("the earliest dated result", later[0]))
    if held and held["first"] and held["first"][:10] > q.end.isoformat():
        begins.append((f"the Internet Archive's first copy of {held['site'].split('/', 1)[0]}", held["first"][:10]))
    until = min((d for _, d in begins), default=None)
    reasons = [f"{what} is from {dmy(d)}" for what, d in begins]
    if held and not held["first"]:
        reasons.append(f"the Internet Archive holds no copy of {held['site']}")
    years = (int(until[:4]) - q.start.year) if until else None
    return {"from": q.start.isoformat(), "until": until, "years": years, "reasons": reasons,
            "summary": f"Nothing searched covers {q.period}"
                       + (f": {'; '.join(reasons)}." if reasons else ".")}  # fmt: skip


def findings(q: Question, results: list[dict[str, Any]], groups: list[dict[str, Any]],
             sources: list[dict[str, Any]], held: dict[str, Any] | None,
             the_gap: dict[str, Any] | None) -> list[str]:  # fmt: skip
    """What the check shows, in plain sentences, the most telling first."""
    out = []
    if the_gap:
        out.append(the_gap["summary"])
    who = q.person or "the role"
    naming = [r for r in results if (r["names_person"] if q.person else True)]
    if naming:
        mine = [a for a in groups if (a["names_person"] if q.person else True)]
        line = f"{len(naming)} result{'s' if len(naming) != 1 else ''} name{'' if len(naming) != 1 else 's'} {who}"
        if len(mine) < len(naming):
            line += f", repeating {len(mine)} account{'s' if len(mine) != 1 else ''}"
        out.append(line + ".")
        dated = [a for a in mine if a["date"]]
        if dated and all(a["date"] > q.end.isoformat() for a in dated) and not any(a["about_period"] for a in mine):
            first = min(a["date"] for a in dated)
            out.append(f"Every dated account naming {who} is from after {q.period} (the earliest {dmy(first)}): "
                       f"they show who held the role later, not in {q.period}.")  # fmt: skip
    elif q.person:
        out.append(f"No result names {q.person}.")
    inside = [r for r in results if r["period"] == "inside"]
    if inside:
        out.append(f"{len(inside)} result{'s are' if len(inside) != 1 else ' is'} dated in {q.period}: read "
                   f"{'them' if len(inside) != 1 else 'it'} first.")  # fmt: skip
    if held and held["pages"]:
        out.append(f"The Internet Archive copied {held['pages']} page{'s' if held['pages'] != 1 else ''} of "
                   f"{held['site']} in {q.period}, {len(held['records'])} of them like the body's records.")  # fmt: skip
    failed = sorted({s["name"] for s in sources if s["status"] == "failed"})
    if failed:
        out.append(f"Did not answer: {', '.join(failed)}. A missing result there is not a negative finding.")
    return out


def next_checks(q: Question, held: dict[str, Any] | None, news_in_period: bool) -> list[dict[str, Any]]:
    """Where to look next, the body's own records from the period first. Suggestions only: each is run when
    the analyst chooses it."""
    year = q.start.year
    span = {"since": q.start.isoformat(), "until": q.end.isoformat()}
    out: list[dict[str, Any]] = [
        {"kind": "read", "title": f"Read the archived copy of {p['url']}, from {dmy(p['date'])}",
         "url": p["raw_url"], "archive_url": p["archive_url"],
         "why": f"The body's own {'document' if p['document'] else 'page'} as it stood in {q.period}, "
                "not as it reads today."}
        for p in (held or {}).get("records") or []
    ]  # fmt: skip
    if held is not None:
        out.append({"kind": "archive", "title": f"Every copy of {q.site} from {year}", "url": held["browse"],
                    "why": "Browse the site as it was then: its board, governance and publications pages."})  # fmt: skip
    host = q.site.split("/", 1)[0]
    where = f"site:{host} " if host else f'"{q.organisation}" '
    out.append({"kind": "search", "title": f"The annual report for {year}", "query": f'{where}"annual report" {year}',
                "since": q.start.isoformat(), "until": date(year + 1, 12, 31).isoformat(), "window": True,
                "why": f"An annual report names the {q.role} for the year it covers, and was written then, not "
                       "copied from a later announcement."})  # fmt: skip
    out.append({"kind": "search", "title": f"Minutes of meetings in {q.period}",
                "query": f"{where}minutes {q.role}", **span,
                "why": "Minutes record who chaired each meeting, on the day.", "window": True})  # fmt: skip
    if not news_in_period:
        out.append({"kind": "search", "title": f"News from {q.period} itself", "query": f'"{q.organisation}" {q.role}',
                    **span, "news": True, "window": True,
                    "why": "Reporting from the time, not a later summary of it."})  # fmt: skip
    return out


def assess(q: Question, found: dict[str, list[dict[str, Any]]], sources: list[dict[str, Any]],
           held: dict[str, Any] | None, today: date) -> dict[str, Any]:  # fmt: skip
    """The whole check: the results, the accounts they repeat, each source's coverage, the gap, and what next."""
    results = combine(found, q, today)
    groups = accounts(results, q)
    years_seen(sources, results)
    if held is not None:
        for s in sources:
            if s["name"] == "internet archive" and held["first"]:
                s["years"] = [int(held["first"][:4]), today.year]
    the_gap = gap(q, results, held)
    news_in_period = any(s["search"] == "news" and s["status"] == "answered" for s in sources) and any(
        "news" in r["searches"] and r["period"] == "inside" for r in results
    )
    return {"question": q.as_dict(), "results": results, "accounts": groups, "sources": sources, "archive": held,
            "gap": the_gap, "findings": findings(q, results, groups, sources, held, the_gap),
            "next": next_checks(q, held, news_in_period)}  # fmt: skip


# ---------------------------------------------------------------- reading a passage
def _role_pattern(role: str) -> re.Pattern[str]:
    words = ROLE_WORDS.get(role.lower(), re.escape(role))
    return re.compile(rf"(?<!\w)(?:{words})(?!\w)", re.I)


_NAME = re.compile(r"(?<![\w-])((?:[A-Z][a-z'\u2019-]+|[A-Z]\.)(?:\s+(?:[A-Z][a-z'\u2019-]+|[A-Z]\.)){1,3})(?![\w-])")


# The end of a sentence: not after a title or an initial ("Dr. Jane Doe", "J. Doe")
_SENTENCE = re.compile(r"(?<!\bMr)(?<!\bMs)(?<!\bDr)(?<!\bMrs)(?<!\bSt)(?<!\b[A-Z])[.!?;]\s+(?=[A-Z])")


def _holder(text: str, start: int, end: int, organisation: str) -> str | None:
    """The name the role is given to: the person's name nearest the role word ("John Smith (Chair)", "Chair:
    Jane Doe", "chaired by Jane Doe"), within a few words of it, the organisation's own words left out."""
    skip = set(organisation.split())
    best: tuple[int, int, str] | None = None
    lo = max([max(0, start - 70), *(m.end() for m in _SENTENCE.finditer(text, 0, start))])
    after = _SENTENCE.search(text, end)
    hi = min(len(text), end + 70, after.start() + 1 if after else len(text))
    for m in _NAME.finditer(text, lo, hi):
        words = [w for w in m[1].split() if w not in _NOT_NAMES and w not in skip]
        if len(words) < 2 or (m.start() < end and m.end() > start):
            continue
        gap = start - m.end() if m.end() <= start else m.start() - end
        rank = (gap, 0 if m.end() <= start else 1, " ".join(words))  # nearest; on a tie, the name before
        best = min(best, rank) if best else rank
    return best[2] if best else None


def _initialled(name: str, person: str) -> bool:
    """ "J. Doe" for "Jane Doe": the same surname, and initials that fit the first names."""
    a, b = name.replace(".", " ").split(), person.split()
    if len(a) < 2 or len(b) < 2 or a[-1].lower() != b[-1].lower():
        return False
    return all(len(x) == 1 and x[0].lower() == y[0].lower() for x, y in zip(a[:-1], b[:-1], strict=False))


def identifies(text: str, q: Question) -> dict[str, Any]:
    """Whether a passage answers the question: does it name someone as the role-holder, and is that the
    person, someone else, or nobody; and does it give a date in the period? A reading aid, to be confirmed by
    reading the passage itself."""
    person = term_pattern(q.person) if q.person else None
    hits = list(_role_pattern(q.role).finditer(text))
    years = {int(y) for y in _YEAR.findall(text)} | {d.year for d in citations.dates_in(text)}
    in_period = any(q.start.year <= y <= q.end.year for y in years)
    named = list(dict.fromkeys(h for m in hits if (h := _holder(text, m.start(), m.end(), q.organisation))))
    mine = [n for n in named if person and person.search(n)]
    initials = [n for n in named if n not in mine and _initialled(n, q.person)]
    others = [n for n in named if n not in mine and n not in initials]
    if mine:
        verdict, said = "names_person", f"Names {q.person} as {q.role}"
    elif initials:
        verdict = "names_initials"
        said = f"Names {initials[0]} as {q.role}: the same initial and surname as {q.person}, so check it is them"
    elif others:
        verdict = "names_other"
        said = f"Names {others[0]} as {q.role}" + (f", not {q.person}" if q.person else "")
    elif hits:
        verdict, said = "role_only", f"Mentions the {q.role} without naming them"
    elif person and person.search(text):
        verdict, said = "person_only", f"Mentions {q.person}, but not as {q.role}"
    else:
        verdict, said = "neither", f"Does not mention the {q.role}" + (f" or {q.person}" if q.person else "")
    when = (f"gives a year in {q.period}" if in_period else
            f"gives no date in {q.period}: check the document's own date" if not years else
            f"gives {', '.join(str(y) for y in sorted(years))}, not {q.period}")  # fmt: skip
    return {"verdict": verdict, "names": named[:5], "in_period": in_period, "summary": f"{said}; {when}."}


# ---------------------------------------------------------------- the case note
def as_note(result: dict[str, Any]) -> tuple[str, str]:
    q = result["question"]
    who = f"{q['role']} of {q['organisation']}"
    title = f"Coverage: {who} in {q['period']}"[:300]
    lines = [f"Question: who was {who} in {q['period']}" + (f" (named so far: {q['person']})" if q["person"] else "")
             + ".", ""]  # fmt: skip
    lines += [f"- {f}" for f in result["findings"]]
    lines += ["", "What was searched:"]
    for s in result["sources"]:
        years = f", results dated {s['years'][0]}-{s['years'][1]}" if s.get("years") else ""
        state = {"answered": f"answered, {s['results']} result(s)", "no_results": "answered, no results",
                 "failed": f"did not answer ({s['detail']})", "not_asked": f"not asked ({s['detail']})"}[s["status"]]  # fmt: skip
        lines.append(f"- {s['label']} ({s['searching']}; {s['records']}): {state}{years}.")
    if result["accounts"]:
        lines += ["", "Accounts (results repeating one account are grouped):"]
        for a in result["accounts"][:15]:
            when = dmy(a["date"]) if a["date"] else "undated"
            lines.append(
                f"- {a['id']}: {a['size']} result(s), earliest {when}: {a['title'] or a['first']} ({a['first']})"
            )
    if result["next"]:
        lines += ["", "Where to look next:"]
        lines += [f"- {n['title']}: {n.get('url') or n.get('query')}. {n['why']}" for n in result["next"]]
    lines += ["", "A gap in what was searched is not a negative finding: it says where to look, not what is there."]
    return title, "\n".join(lines)[:10000]
