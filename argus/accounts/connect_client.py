"""How modules reach a premium source: with the API key set on this server.

* **A key** (e.g. ``ARGUS_COMPANIES_HOUSE_API_KEY``, or set in the owner console): the lookup goes straight
  from this Argus to the source, through the scan's route, and nobody else sees it.
* No key: the source is not available, and modules that need it are not run.

(Until 1.138.0 a desktop copy of Argus could also borrow the operator's keys through Argus Connect, paid in
credits. The desktop edition is gone, and Connect with it.)
"""

from __future__ import annotations

from typing import Any

from argus.accounts.connectors import LABELS, ConnectError, call_source
from argus.core.settings import get_settings

OWN_KEYS = {"companies_house": "companies_house_api_key", "web_search": "web_search_api_key",
            "opencorporates": "opencorporates_api_key", "courtlistener": "courtlistener_api_key",
            "tineye": "tineye_api_key", "socialfetch": "socialfetch_api_key", "serper": "serper_api_key",
            "serpapi": "serpapi_api_key", "whoxy": "whoxy_api_key"}  # fmt: skip
SEARCH_ENGINES = ("web_search", "serper", "serpapi")  # every key that adds a search engine to web searches


def own_key(provider: str) -> str:
    """The source's API key, as set in the configuration or the owner console ("" when there is none)."""
    value = getattr(get_settings(), OWN_KEYS.get(provider, ""), None)
    return value.get_secret_value() if value else ""


def anthropic_key() -> str:
    value = get_settings().anthropic_api_key
    return value.get_secret_value() if value else ""


def available(provider: str) -> bool:
    if provider == "web_search":  # a web search runs on every search engine with a key set
        return any(own_key(p) for p in SEARCH_ENGINES)
    if provider == "image_search":  # Google Lens and Yandex Images
        return bool(own_key("serper") or own_key("serpapi"))
    return bool(own_key(provider))


async def lookup(session: Any, provider: str, name: str, params: dict[str, Any]) -> dict[str, Any]:
    """The source's answer (``{"not_found": True}`` when it has nothing). Raises ConnectError.

    A web search (``web_search``/``web``), news search (``web_search``/``news``) or reverse image search
    (``web_search``/``images``) asks every search engine with a key set and merges their results
    (``argus.accounts.web_search``)."""
    if provider == "web_search" and name in ("web", "news", "images"):
        from argus.accounts import web_search

        keys = {p: own_key(p) for p in SEARCH_ENGINES}
        if name == "news":
            return await web_search.news(session, str(params.get("q") or ""), keys)
        if name == "images":
            return await web_search.images(session, str(params.get("url") or ""), keys)
        return await web_search.search(session, str(params.get("q") or ""), keys, get_settings().serpapi_engines)
    key = own_key(provider)
    if not key:
        raise ConnectError(503, f"{LABELS[provider]} needs an API key (owner console → Data sources)")
    return await call_source(session, provider, name, params, key)


# ---------------------------------------------------------------------------- the AI analyst
def ai_access() -> str | None:
    """How the AI analyst is reached: "own_key" (this server's Claude key), or None (not available)."""
    return "own_key" if anthropic_key() else None


async def ai(task: str, material: str, extra: str = "") -> dict[str, Any]:
    """Run an AI analyst task with this server's Claude key.

    Returns ``{"output", "model", "cut_off", "usage", "via", "credits"}``. Raises AnalystError.
    """
    from argus.intel.analyst import AnalystError, run_task

    if ai_access() is None:
        raise AnalystError(503, "The AI analyst needs a Claude (Anthropic) API key: owner console → AI analyst")
    result = await run_task(task, material, key=anthropic_key(), settings=get_settings(), extra=extra)
    return {**result, "via": "own_key", "credits": None}
