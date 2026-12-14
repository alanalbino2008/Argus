"""Premium data sources: a fixed menu of lookups, reached with the server's own API keys.

**A fixed menu, never a proxy.** Each source exposes a short list of named lookups ("company",
"officers"...). Their parameters are validated against strict patterns and placed into fixed URLs
on the source's own host, so nothing a user types can make Argus call any other address or path
with the server's keys.
"""

from __future__ import annotations

import asyncio
import base64
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from argus.intel import paid_lookups

COMPANIES_HOUSE = "https://api.company-information.service.gov.uk"
WEB_SEARCH = "https://api.search.brave.com/res/v1"
_COMPANY_NUMBER = re.compile(r"^[A-Z0-9]{8}$")
_OFFICER_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


class ConnectError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


@dataclass(frozen=True)
class Operation:
    path: str  # with {placeholders} for validated parameters
    params: dict[str, re.Pattern[str] | None]  # parameter -> pattern (None: free text, length-capped)
    query: dict[str, str]  # fixed query parameters
    credits: int


CATALOGUE: dict[str, dict[str, Operation]] = {
    "companies_house": {
        "search_companies": Operation("/search/companies", {"q": None}, {"items_per_page": "5"}, 1),
        "company": Operation("/company/{number}", {"number": _COMPANY_NUMBER}, {}, 1),
        "officers": Operation("/company/{number}/officers", {"number": _COMPANY_NUMBER}, {"items_per_page": "35"}, 1),
        "psc": Operation(
            "/company/{number}/persons-with-significant-control",
            {"number": _COMPANY_NUMBER},
            {"items_per_page": "25"},
            1,
        ),
        "officers_all": Operation(  # every officer, past and present, for the director check
            "/company/{number}/officers", {"number": _COMPANY_NUMBER}, {"items_per_page": "100"}, 1
        ),
        "filing_history": Operation(  # the appointment and resignation forms (AP01, TM01...) and corrections
            "/company/{number}/filing-history",
            {"number": _COMPANY_NUMBER},
            {"category": "officers", "items_per_page": "100"},
            1,
        ),
        "search_officers": Operation("/search/officers", {"q": None}, {"items_per_page": "10"}, 1),
        "appointments": Operation(
            "/officers/{officer_id}/appointments", {"officer_id": _OFFICER_ID}, {"items_per_page": "35"}, 1
        ),
    },
}
# A time window, in each engine's own form: Brave "2019-01-01to2019-12-31", Google "cdr:1,cd_min:1/1/2019,cd_max:
# 12/31/2019" (Google's month-first form, sent to Google only), DuckDuckGo "2019-01-01..2019-12-31".
_FRESHNESS = re.compile(r"^\d{4}-\d{2}-\d{2}to\d{4}-\d{2}-\d{2}$")
_TBS = re.compile(r"^cdr:1,cd_min:\d{1,2}/\d{1,2}/\d{4},cd_max:\d{1,2}/\d{1,2}/\d{4}$")
_DDG_RANGE = re.compile(r"^\d{4}-\d{2}-\d{2}\.\.\d{4}-\d{2}-\d{2}$")
CATALOGUE["web_search"] = {
    # The web's mentions of an exact phone number or email address (Brave Search API).
    "web": Operation("/web/search", {"q": None}, {"count": "20", "safesearch": "off", "text_decorations": "false"}, 1),
    "news": Operation("/news/search", {"q": None}, {"count": "20", "safesearch": "off"}, 1),
    # The same, limited to pages dated within a window (argus/intel/time_window.py)
    "web_window": Operation(
        "/web/search",
        {"q": None, "freshness": _FRESHNESS},
        {"count": "20", "safesearch": "off", "text_decorations": "false"},
        1,
    ),
    "news_window": Operation(
        "/news/search", {"q": None, "freshness": _FRESHNESS}, {"count": "20", "safesearch": "off"}, 1
    ),
}
# More search engines, each through its own licensed search API (never by scraping a search engine's pages):
# Serper (Google's results) and SerpApi (Google, Bing, DuckDuckGo and Yandex). Argus asks them all at once
# and merges what they find (``argus/accounts/web_search.py``).
_PICTURE_URL = re.compile(r"^https://[^\s]{4,2000}$")
CATALOGUE["serper"] = {
    "web": Operation("/search", {"q": None}, {"num": "10"}, 1),
    "news": Operation("/news", {"q": None}, {"num": "10"}, 1),
    "lens": Operation("/lens", {"url": _PICTURE_URL}, {}, 3),  # Google Lens: pages showing a picture
    "web_window": Operation("/search", {"q": None, "tbs": _TBS}, {"num": "10"}, 1),
    "news_window": Operation("/news", {"q": None, "tbs": _TBS}, {"num": "10"}, 1),
}
CATALOGUE["serpapi"] = {
    "google": Operation("/search.json", {"q": None}, {"engine": "google", "safe": "off"}, 1),
    "bing": Operation("/search.json", {"q": None}, {"engine": "bing", "count": "20"}, 1),
    "duckduckgo": Operation("/search.json", {"q": None}, {"engine": "duckduckgo"}, 1),
    "yandex": Operation("/search.json", {"text": None}, {"engine": "yandex"}, 1),
    "google_news": Operation("/search.json", {"q": None}, {"engine": "google_news"}, 1),
    # Google Lens, only the pages showing the very same picture (not "visually similar" ones)
    "google_lens": Operation(
        "/search.json", {"url": _PICTURE_URL}, {"engine": "google_lens", "type": "exact_matches"}, 1
    ),
    "yandex_images": Operation("/search.json", {"url": _PICTURE_URL}, {"engine": "yandex_images"}, 1),
    "google_window": Operation("/search.json", {"q": None, "tbs": _TBS}, {"engine": "google", "safe": "off"}, 1),
    "duckduckgo_window": Operation("/search.json", {"q": None, "df": _DDG_RANGE}, {"engine": "duckduckgo"}, 1),
    "google_news_window": Operation("/search.json", {"q": None, "tbs": _TBS}, {"engine": "google", "tbm": "nws"}, 1),
}
POST_JSON = {"serper"}  # sources that take the lookup as a JSON body
# OpenCorporates: company registers of about 140 jurisdictions, and their officers.
_JURISDICTION = re.compile(r"^[a-z]{2}(_[a-z]{2})?$")
_REGISTER_NUMBER = re.compile(r"^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9 .-]{0,39}$")  # no slashes, no ".."
CATALOGUE["opencorporates"] = {
    "search_companies": Operation("/companies/search", {"q": None}, {"per_page": "10", "order": "score"}, 2),
    "company": Operation(
        "/companies/{jurisdiction}/{number}", {"jurisdiction": _JURISDICTION, "number": _REGISTER_NUMBER}, {}, 2
    ),
    "search_officers": Operation("/officers/search", {"q": None}, {"per_page": "20", "order": "score"}, 2),
}
# CourtListener (Free Law Project): US federal court dockets (PACER/RECAP) and opinions.
CATALOGUE["courtlistener"] = {
    "dockets": Operation("/search/", {"q": None}, {"type": "r", "order_by": "dateFiled desc"}, 2),
    "opinions": Operation("/search/", {"q": None}, {"type": "o", "order_by": "dateFiled desc"}, 2),
}
# TinEye: where else an image appears on the web (reverse image search), by the image's address.
_IMAGE_URL = re.compile(r"^https?://[^\s]{4,2000}$")
CATALOGUE["tineye"] = {
    "search": Operation("/search/", {"image_url": _IMAGE_URL}, {"limit": "50", "sort": "score", "order": "desc"}, 3),
}
# SocialFetch: public profiles as a logged-out visitor sees them, where the site itself shows a sign-in
# wall to automated visitors. Profile lookups only: never contact details, followers or stories.
_HANDLE = re.compile(r"^@?[A-Za-z0-9._-]{1,100}$")
_FACEBOOK_URL = re.compile(r"^https://(www\.|m\.)?facebook\.com/[A-Za-z0-9.\-/=?_]{1,200}$")
CATALOGUE["socialfetch"] = {
    "linkedin": Operation("/v2/linkedin/profiles", {"handle": _HANDLE}, {}, 5),
    "instagram": Operation("/v2/instagram/profiles/{profile}", {"profile": _HANDLE}, {}, 1),
    "x": Operation("/v1/twitter/profiles/{handle}", {"handle": _HANDLE}, {"by": "handle"}, 1),
    "facebook": Operation("/v1/facebook/profiles", {"url": _FACEBOOK_URL}, {}, 1),
    "tiktok": Operation("/v1/tiktok/profiles/{handle}", {"handle": _HANDLE}, {}, 1),
    "threads": Operation("/v1/threads/profiles/{handle}", {"handle": _HANDLE}, {}, 1),
    "snapchat": Operation("/v1/snapchat/profiles/{handle}", {"handle": _HANDLE}, {}, 1),
    "youtube": Operation("/v1/youtube/channel", {"handle": _HANDLE}, {}, 1),
}
# Whoxy: WHOIS history searched backwards, by a registrant's email address or name (historic records too).
CATALOGUE["whoxy"] = {
    "by_email": Operation(
        "/", {"email": re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")}, {"reverse": "whois"}, 1
    ),
    "by_name": Operation("/", {"name": re.compile(r"^[^\W\d_][\w .'-]{2,79}$")}, {"reverse": "whois"}, 1),
}
BASES = {"companies_house": COMPANIES_HOUSE, "web_search": WEB_SEARCH, "tineye": "https://api.tineye.com/rest",
         "opencorporates": "https://api.opencorporates.com/v0.4", "courtlistener": "https://www.courtlistener.com/api/rest/v4",
         "socialfetch": "https://api.socialfetch.dev", "serper": "https://google.serper.dev",
         "serpapi": "https://serpapi.com", "whoxy": "https://api.whoxy.com"}  # fmt: skip
LABELS = {"companies_house": "UK Companies House", "web_search": "Web search", "opencorporates": "OpenCorporates",
          "courtlistener": "US court records (CourtListener)", "tineye": "Reverse image search (TinEye)",
          "socialfetch": "SocialFetch", "serper": "Google search (Serper)", "serpapi": "SerpApi", "whoxy": "Domain registrations (Whoxy)"}  # fmt: skip


def _auth_query(provider: str, key: str) -> dict[str, str]:
    """Sources that take the key as a query parameter rather than a header."""
    if provider == "serpapi":
        return {"api_key": key}  # SerpApi takes the key only this way (sent over HTTPS, never logged)
    if provider == "whoxy":
        return {"key": key}
    return {"api_token": key} if provider == "opencorporates" else {}


def _auth(provider: str, key: str) -> dict[str, str]:
    if provider == "web_search":
        return {"X-Subscription-Token": key}
    if provider in ("opencorporates", "serpapi", "whoxy"):
        return {}
    if provider == "serper":
        return {"X-API-KEY": key}
    if provider == "courtlistener":
        return {"Authorization": f"Token {key}"}
    if provider in ("tineye", "socialfetch"):
        return {"x-api-key": key}
    token = base64.b64encode(f"{key}:".encode()).decode()  # HTTP Basic: the key is the user name
    return {"Authorization": f"Basic {token}"}


def operation(provider: str, name: str) -> Operation:
    try:
        return CATALOGUE[provider][name]
    except KeyError as exc:
        raise ConnectError(404, f"Unknown lookup {provider}/{name}") from exc


def build(provider: str, name: str, params: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """The exact URL and query for a lookup, with every parameter validated."""
    op = operation(provider, name)
    values: dict[str, str] = {}
    for key, pattern in op.params.items():
        value = str(params.get(key, "")).strip()
        if key == "number" and provider == "companies_house":
            value = value.upper().zfill(8)
        longest = 2000 if key in ("image_url", "url") else 160
        if not value or len(value) > longest or (pattern is not None and not pattern.match(value)):
            raise ConnectError(422, f"Invalid {key} for {provider}/{name}")
        values[key] = value
    path_keys = set(re.findall(r"{(\w+)}", op.path))
    path = op.path.format(**{k: quote(v, safe="") for k, v in values.items() if k in path_keys})
    query = {**op.query, **{k: v for k, v in values.items() if k not in path_keys}}
    return BASES[provider] + path, query


# Search engines limit how many searches a key may make each second (Brave's free plan: one). A person
# search runs several sources at once, so their searches are spaced out here, and a "too many requests"
# answer is waited out and tried again, instead of the rest of that source's searches being lost.
RETRIES_ON_429 = 3
_next_turn: dict[tuple[str, int], float] = {}
_turn_locks: dict[tuple[str, int], asyncio.Lock] = {}


def per_second(provider: str) -> float:
    """How many requests a second the source allows this server (0: no limit Argus needs to keep to)."""
    if provider == "web_search":
        from argus.core.settings import get_settings

        return float(max(1, get_settings().web_search_per_second))
    return {"serper": 5.0, "serpapi": 2.0}.get(provider, 0.0)


async def wait_turn(provider: str) -> None:
    rate = per_second(provider)
    if rate <= 0:
        return
    key = (provider, id(asyncio.get_running_loop()))
    lock = _turn_locks.setdefault(key, asyncio.Lock())
    async with lock:
        wait = _next_turn.get(key, 0.0) - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        _next_turn[key] = time.monotonic() + 1.05 / rate


def _retry_after(resp: Any, attempt: int) -> float:
    try:
        value = float((getattr(resp, "headers", None) or {}).get("Retry-After") or 0)
    except (TypeError, ValueError):
        value = 0.0
    return min(10.0, value) if value > 0 else 1.5 * (attempt + 1)


async def call_source(http: Any, provider: str, name: str, params: dict[str, Any], key: str) -> dict[str, Any]:
    """Run a lookup against the source itself with ``key`` (the operator's, or the customer's own).

    A source that charges per request is counted against the scan's workspace first (``argus.intel.paid_lookups``):
    a workspace that has used its month's requests is not asked again (402, as when the account has no credits),
    and a request the source refused or that failed is not counted."""
    url, query = build(provider, name, params)  # an invalid lookup is refused before anything is counted
    if provider not in paid_lookups.LIMITS:
        return await _call(http, provider, url, query, key)
    limit = paid_lookups.limit_for(provider)
    try:
        reservation = await paid_lookups.reserve(provider, limit)
    except paid_lookups.Refused as exc:
        unit = "searches" if "search" in paid_lookups.LIMITS[provider] else "lookups"
        raise ConnectError(402, f"{LABELS[provider]}: not asked, this workspace has used its {limit} {unit} "
                                "for this month") from exc  # fmt: skip
    except Exception as exc:  # the count could not be checked: not asked, rather than charged unchecked
        raise ConnectError(503, f"{LABELS[provider]}: not asked, the monthly limit could not be checked "
                                f"({type(exc).__name__})") from exc  # fmt: skip
    charged = False
    try:
        answer = await _call(http, provider, url, query, key)
        charged = True
        return answer
    finally:
        await paid_lookups.settle(reservation, charged=charged)


async def _call(http: Any, provider: str, url: str, query: dict[str, Any], key: str) -> dict[str, Any]:
    headers = {"Accept": "application/json", **_auth(provider, key)}
    for attempt in range(RETRIES_ON_429 + 1):
        await wait_turn(provider)
        if provider in POST_JSON:
            body = {k: int(v) if v.isdigit() else v for k, v in query.items()}
            request = http.post(url, json=body, headers={**headers, "Content-Type": "application/json"})
        else:
            request = http.get(url, params={**query, **_auth_query(provider, key)}, headers=headers)
        async with request as resp:
            if provider == "serpapi" and resp.status == 429:
                raise ConnectError(402, "SerpApi: no searches left on the plan this month")
            if resp.status == 429 and attempt < RETRIES_ON_429 and per_second(provider) > 0:
                pause = _retry_after(resp, attempt)
            else:
                pause = 0.0
                if resp.status == 404:
                    return {"not_found": True}
                if resp.status in (401, 403):
                    raise ConnectError(502, f"{LABELS[provider]} refused the key")
                if resp.status == 402:
                    raise ConnectError(402, f"{LABELS[provider]}: no credits left on the account")
                if resp.status == 429:
                    raise ConnectError(503, f"{LABELS[provider]} is rate-limiting requests; try again shortly")
                if resp.status != 200:
                    raise ConnectError(502, f"{LABELS[provider]} answered {resp.status}")
                data = await resp.json(content_type=None)
                break
        await asyncio.sleep(pause)
    return data if isinstance(data, dict) else {"items": data}
