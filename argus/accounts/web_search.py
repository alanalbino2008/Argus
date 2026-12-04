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
from dataclasses import dataclass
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


def engines(keys: dict[str, str], serpapi_engines: str = "google") -> list[Engine]:
    """The engines a search asks, given the keys that are set."""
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


def _text(value: Any, limit: int) -> str:
    return re.sub(r"<[^>]+>", "", str(value or ""))[:limit]


def normalise(engine: Engine, answer: dict[str, Any]) -> list[dict[str, Any]]:
    """An engine's answer as Brave-shaped results: ``url``, ``title``, ``description``, ``age``."""
    if answer.get("not_found"):
        return []
    if engine.provider == "web_search":
        rows = (answer.get("web") or {}).get("results") or []
        return [dict(r) for r in rows if isinstance(r, dict) and r.get("url")]
    if engine.provider == "serper":
        rows = answer.get("organic") or []
    else:
        error = str(answer.get("error") or "")
        if error and not re.search(r"hasn't returned any results|no results", error, re.I):
            raise ConnectError(502, f"SerpApi ({engine.name}): {error[:200]}")
        rows = answer.get("organic_results") or []
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        url = str(r.get("link") or r.get("url") or "")
        if url.startswith(("https://", "http://")):
            out.append({"url": url, "title": _text(r.get("title"), 300), "description": _text(r.get("snippet"), 600),
                        "age": r.get("date")})  # fmt: skip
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


async def search(session: Any, query: str, keys: dict[str, str], serpapi_engines: str = "google") -> dict[str, Any]:
    """Ask every engine with a key at once. Raises ConnectError only when every engine failed."""
    asked = engines(keys, serpapi_engines)
    if not asked:
        raise ConnectError(503, "Web search needs a search engine API key (owner console → Data sources)")

    async def one(engine: Engine) -> list[dict[str, Any]]:
        answer = await call_source(
            session, engine.provider, engine.lookup, {engine.param: query}, keys[engine.provider]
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
    return {"web": {"results": merge(found)}, "engines": {e.name: len(rows) for e, rows in found}, "errors": errors}
