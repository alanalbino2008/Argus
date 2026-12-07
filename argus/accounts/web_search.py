"""One web search, many search engines: every engine with a key set is asked at once, and what they find is merged.

Each engine indexes the web differently, so a person, a username or a phone number that one engine misses is
often on another's first page. Argus reaches each engine through its own licensed search API, never by
scraping a search engine's result pages (which their terms forbid, and which they block):

=============  ==============================================  ===========================================
Engine          Through                                          Key (owner console → Data sources)
=============  ==============================================  ===========================================
Brave           Brave Search API                                 Brave Search API key
Google          Serper (Google's results)                        Serper API key
Google          SerpApi, when there is no Serper key             SerpApi API key
Bing            SerpApi                                          SerpApi API key, "bing" in SerpApi engines
DuckDuckGo      SerpApi                                          SerpApi API key, "duckduckgo" in engines
Yandex          SerpApi                                          SerpApi API key, "yandex" in engines
=============  ==============================================  ===========================================

The answer has the Brave Search API's shape (``{"web": {"results": [{url, title, description, age}]}}``), so
every module that searches the web gets every engine without changing. Results are interleaved by rank (each
engine's first result, then each one's second...) and a page found by several engines appears once, listing
them all in ``engines``: a page more engines rank for a precise search is more likely to be the right one.

An engine that fails (no credits left, key refused, rate limit) doesn't lose the others' results: its error
is in ``errors``. Only when every engine fails is the search an error.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import date
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from argus.accounts.connectors import ConnectError, call_source
from argus.core.runctx import report_error

SERPAPI_ENGINES = ("google", "bing", "duckduckgo", "yandex")
MAX_RESULTS = 40


@dataclass(frozen=True)
class Engine:
    name: str  # what the engine is ("google")
    provider: str  # whose API key and lookup reach it ("serper")
    lookup: str
    param: str = "q"
    rows: tuple[str, ...] = ("organic", "organic_results")  # where the engine's answer lists its results
    same_picture: bool = False  # an image search that lists only pages showing the very same picture


def engines(keys: dict[str, str], serpapi_engines: str = "google") -> list[Engine]:
    """The engines a web search asks, given the keys that are set."""
    out = []
    if keys.get("web_search"):
        out.append(Engine("brave", "web_search", "web"))
    if keys.get("serper"):
        out.append(Engine("google", "serper", "web"))
    if keys.get("serpapi"):
        wanted = [e for e in re.split(r"[\s,]+", serpapi_engines.lower()) if e in SERPAPI_ENGINES] or ["google"]
        for name in dict.fromkeys(wanted):
            if name == "google" and keys.get("serper"):
                continue  # Google's results already come from Serper: don't pay for them twice
            out.append(Engine(name, "serpapi", name, "text" if name == "yandex" else "q"))
    return out


def news_engines(keys: dict[str, str]) -> list[Engine]:
    """The news searches asked: Brave News, and Google News (through Serper, or SerpApi without it)."""
    out = []
    if keys.get("web_search"):
        out.append(Engine("brave news", "web_search", "news", rows=("results",)))
    if keys.get("serper"):
        out.append(Engine("google news", "serper", "news", rows=("news",)))
    elif keys.get("serpapi"):
        out.append(Engine("google news", "serpapi", "google_news", rows=("news_results",)))
    return out


def image_engines(keys: dict[str, str]) -> list[Engine]:
    """The reverse image searches asked for a picture's address: Google Lens and Yandex Images.

    Through SerpApi, Google Lens lists only the pages showing the very same picture; Serper's Lens and
    Yandex list visually similar pictures too, which may be of someone else entirely."""
    out = []
    if keys.get("serpapi"):
        out.append(Engine("google lens", "serpapi", "google_lens", "url", ("exact_matches", "visual_matches"), True))
    elif keys.get("serper"):
        out.append(Engine("google lens", "serper", "lens", "url", ("organic", "visual_matches", "images")))
    if keys.get("serpapi"):
        out.append(Engine("yandex images", "serpapi", "yandex_images", "url",
                          ("image_results", "images_results", "similar_images", "sites", "organic_results")))  # fmt: skip
    return out


def _text(value: Any, limit: int) -> str:
    return re.sub(r"<[^>]+>", "", str(value or ""))[:limit]


def _items(rows: Any) -> list[dict[str, Any]]:
    """Result items, with the stories grouped under a news item counted as items of their own."""
    out: list[dict[str, Any]] = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict):
            out.append(r)
            out.extend(x for x in r.get("stories") or [] if isinstance(x, dict))
    return out


def normalise(engine: Engine, answer: dict[str, Any]) -> list[dict[str, Any]]:
    """An engine's answer as Brave-shaped results: ``url``, ``title``, ``description``, ``age`` (and ``source``)."""
    if answer.get("not_found"):
        return []
    if engine.provider == "web_search" and engine.lookup in ("web", "web_window"):
        brave = (answer.get("web") or {}).get("results") or []
        return [dict(r) for r in brave if isinstance(r, dict) and r.get("url")]
    error = str(answer.get("error") or "")
    if error and not re.search(r"hasn't returned any results|no results", error, re.I):
        raise ConnectError(502, f"{engine.name}: {error[:200]}")
    rows: list[dict[str, Any]] = []
    for key in engine.rows:
        rows += _items(answer.get(key))
    out = []
    for r in rows:
        url = str(r.get("link") or r.get("url") or "")
        if not url.startswith(("https://", "http://")):
            continue
        source = r.get("source")
        source = source.get("name") if isinstance(source, dict) else source
        out.append({"url": url, "title": _text(r.get("title"), 300),
                    "description": _text(r.get("snippet") or r.get("description"), 600),
                    "age": r.get("date") or r.get("age"), "source": _text(source, 120) or None})  # fmt: skip
    return out


def _same_page(url: str) -> str:
    """One key for the same page however each engine writes it (scheme, "www.", trailing slash, fragment)."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().removeprefix("www.").removeprefix("m.")
    return urlunsplit(("", host, parts.path.rstrip("/") or "/", parts.query, ""))


def merge(found: list[tuple[Engine, list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    """Interleave the engines' results by rank; a page found by several engines appears once."""
    merged: dict[str, dict[str, Any]] = {}
    longest = max((len(rows) for _, rows in found), default=0)
    for rank in range(longest):
        for engine, rows in found:
            if rank >= len(rows):
                continue
            row = rows[rank]
            key = _same_page(row["url"])
            if key in merged:
                seen = merged[key]
                if engine.name not in seen["engines"]:
                    seen["engines"].append(engine.name)
                if len(row.get("description") or "") > len(seen.get("description") or ""):
                    seen["description"] = row["description"]  # the fuller summary
                continue
            merged[key] = {**row, "engines": [engine.name]}
    return list(merged.values())[:MAX_RESULTS]


async def ask(
    session: Any,
    asked: list[Engine],
    value: str,
    keys: dict[str, str],
    extra: Callable[[Engine], dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Ask every engine at once and merge their results. Raises ConnectError only when every engine failed.

    ``extra`` gives each engine more parameters (a time window, in that engine's own form)."""
    if not asked:
        raise ConnectError(503, "Web search needs a search engine API key (owner console → Data sources)")

    async def one(engine: Engine) -> list[dict[str, Any]]:
        answer = await call_source(
            session,
            engine.provider,
            engine.lookup,
            {engine.param: value, **(extra(engine) if extra else {})},
            keys[engine.provider],
        )
        return normalise(engine, answer)

    answers = await asyncio.gather(*(one(e) for e in asked), return_exceptions=True)
    found: list[tuple[Engine, list[dict[str, Any]]]] = []
    errors: dict[str, str] = {}
    failures: list[ConnectError] = []
    for engine, answer in zip(asked, answers, strict=True):
        if isinstance(answer, ConnectError):
            errors[engine.name] = answer.detail
            failures.append(answer)
        elif isinstance(answer, asyncio.CancelledError):
            raise answer
        elif isinstance(answer, BaseException):
            errors[engine.name] = f"{type(answer).__name__}: {str(answer)[:200]}"
            failures.append(ConnectError(503, errors[engine.name]))  # a network error: worth trying the next search
        else:
            found.append((engine, answer))
    if not found:
        # Every engine failed: the most telling reason (no credits, then a refused key) decides what callers do.
        raise min(failures, key=lambda f: {402: 0, 502: 1}.get(f.status, 2))
    for name, detail in errors.items():
        report_error(f"web search ({name})", detail)  # the others answered: shown with the scan's source errors
    same = {e.name for e, _ in found if e.same_picture}
    results = merge(found)
    for r in results:
        if same:
            r["same_picture"] = any(e in same for e in r["engines"])
    return {"web": {"results": results}, "engines": {e.name: len(rows) for e, rows in found}, "errors": errors}


async def search(session: Any, query: str, keys: dict[str, str], serpapi_engines: str = "google") -> dict[str, Any]:
    """A web search on every engine with a key."""
    return await ask(session, engines(keys, serpapi_engines), query, keys)


async def news(session: Any, query: str, keys: dict[str, str]) -> dict[str, Any]:
    """A news search: Brave News and Google News."""
    return await ask(session, news_engines(keys), query, keys)


async def images(session: Any, picture_url: str, keys: dict[str, str]) -> dict[str, Any]:
    """Pages showing a picture: Google Lens and Yandex Images. ``same_picture`` marks the exact matches."""
    return await ask(session, image_engines(keys), picture_url, keys)


# ---------------------------------------------------------------- a time window
# Each engine's lookup limited to pages dated within a window. Bing and Yandex have no date range in their
# search APIs (through SerpApi), so a time-window search does not ask them: their results could not be
# kept to the window.
WINDOW_LOOKUPS = {
    ("web_search", "web"): "web_window",
    ("web_search", "news"): "news_window",
    ("serper", "web"): "web_window",
    ("serper", "news"): "news_window",
    ("serpapi", "google"): "google_window",
    ("serpapi", "duckduckgo"): "duckduckgo_window",
    ("serpapi", "google_news"): "google_news_window",
}
NO_DATE_FILTER = "its search API cannot limit results to dates, so it is not asked"


def window_engines(
    keys: dict[str, str], serpapi_engines: str = "google", news: bool = False
) -> tuple[list[Engine], dict[str, str]]:
    """The engines a time-window search asks, and those it can't (with why)."""
    asked, skipped = [], {}
    for engine in news_engines(keys) if news else engines(keys, serpapi_engines):
        lookup = WINDOW_LOOKUPS.get((engine.provider, engine.lookup))
        if lookup:
            asked.append(replace(engine, lookup=lookup))
        else:
            skipped[engine.name] = NO_DATE_FILTER
    return asked, skipped


def window_params(engine: Engine, since: date, until: date) -> dict[str, str]:
    """The window in the engine's own form (Google's is month first; it goes to Google only)."""
    if engine.provider == "web_search":
        return {"freshness": f"{since.isoformat()}to{until.isoformat()}"}
    if engine.lookup == "duckduckgo_window":
        return {"df": f"{since.isoformat()}..{until.isoformat()}"}
    return {"tbs": f"cdr:1,cd_min:{since.month}/{since.day}/{since.year},cd_max:{until.month}/{until.day}/{until.year}"}


async def window(session: Any, query: str, keys: dict[str, str], since: date, until: date, *,
                 news: bool = False, serpapi_engines: str = "google") -> dict[str, Any]:  # fmt: skip
    """A web (or news) search for pages dated from ``since`` to ``until``, on every engine that can."""
    asked, skipped = window_engines(keys, serpapi_engines, news)
    if not asked:
        raise ConnectError(
            503, "A time-window search needs a Brave, Serper or SerpApi key (owner console → Data sources)"
        )
    found = await ask(session, asked, query, keys, lambda e: window_params(e, since, until))
    return {**found, "skipped": skipped}
