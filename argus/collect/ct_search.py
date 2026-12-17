"""Searching Certificate Transparency for a domain's names, without depending on one service (1.222.0).

crt.sh is free and has no key, but it is often slow or down. Before 1.222.0 the subdomain finder asked crt.sh
alone, so an outage there meant no certificate names at all. Now:

* **crt.sh first**, as before (it sees the most logs).
* **Cert Spotter** when crt.sh fails. It is also one of passive DNS's sources, so it is asked at most once per
  scan and domain, whichever module asks first, and both use the answer. With the operator's key
  (``certspotter_api_key``) the request is authenticated; SSLMate asks production users to sign up for one (the
  free plan allows 10 whole-domain searches an hour). After a "rate limited" answer Cert Spotter is left alone
  for a while (its ``Retry-After``, or 15 minutes), rather than asked again by every scan.
* **What the workspace already saw** (:mod:`argus.collect.resolver`): names under the domain that the workspace's
  DNS history recorded. Local, so free and always there.

Each lookup counts towards the scan's cost (:mod:`argus.core.costs`): ``crtsh`` and ``certspotter`` as live
lookups, ``dns_history`` as a local one.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from argus.core import costs

logger = logging.getLogger("argus.ct_search")
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
CRTSH = "https://crt.sh/"
PAUSE_SECONDS = 900.0  # after a rate limit with no Retry-After
MAX_WAIT = 6 * 3600.0


class Unavailable(Exception):
    """The source didn't answer (down, refused, or paused after a rate limit)."""


_paused_until = 0.0


def reset() -> None:
    """Forget a rate-limit pause (tests)."""
    global _paused_until
    _paused_until = 0.0


def _key() -> str:
    from argus.core.settings import get_settings

    value = getattr(get_settings(), "certspotter_api_key", None)
    return value.get_secret_value() if value else ""


def _retry_after(value: str | None) -> float:
    try:
        return min(MAX_WAIT, max(1.0, float(value))) if value else PAUSE_SECONDS
    except ValueError:
        return PAUSE_SECONDS


async def _ask_certspotter(http: Any, domain: str) -> set[str]:
    global _paused_until
    if time.monotonic() < _paused_until:
        raise Unavailable("Cert Spotter paused after its rate limit")
    params = [("domain", domain), ("include_subdomains", "true"), ("expand", "dns_names")]
    key = _key()
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    costs.answered("certspotter", "api")
    async with http.get(CERTSPOTTER, params=params, headers=headers) as resp:
        if resp.status != 200:
            body: Any = None
            try:
                body = await resp.json(content_type=None)
            except ValueError:  # an error page that isn't JSON
                body = None
            code = body.get("code") if isinstance(body, dict) else None
            if resp.status == 429 or code == "rate_limited":
                _paused_until = time.monotonic() + _retry_after(resp.headers.get("Retry-After"))
                raise Unavailable("Cert Spotter's rate limit was reached")
            raise Unavailable(f"Cert Spotter answered HTTP {resp.status}")
        rows = await resp.json(content_type=None)
    return (
        {str(n) for row in rows if isinstance(row, dict) for n in row.get("dns_names") or ()}
        if isinstance(rows, list)
        else set()
    )


async def certspotter(http: Any, domain: str) -> set[str]:
    """Names on certificates for ``domain`` and its subdomains, from Cert Spotter (once per scan and domain)."""
    ledger = costs.current.get()
    if ledger is None:  # outside a scan
        return await _ask_certspotter(http, domain)
    key = ("certspotter", domain)
    task = ledger.shared.get(key)
    if task is None:
        task = ledger.shared[key] = asyncio.ensure_future(_ask_certspotter(http, domain))
    return set(await asyncio.shield(task))


async def crtsh(http: Any, domain: str, timeout: Any = None) -> set[str]:
    """Names on certificates for ``domain``'s subdomains, from crt.sh."""
    costs.answered("crtsh", "api")
    kwargs = {"timeout": timeout} if timeout is not None else {}
    async with http.get(CRTSH, params={"q": f"%.{domain}", "output": "json"}, **kwargs) as resp:
        if resp.status != 200:
            raise Unavailable(f"crt.sh answered HTTP {resp.status}")
        rows = await resp.json(content_type=None)
    if not isinstance(rows, list):
        raise Unavailable("crt.sh sent something other than a list")
    return {n for row in rows if isinstance(row, dict) for n in str(row.get("name_value") or "").split("\n")}


async def seen_before(domain: str) -> set[str]:
    """Names under ``domain`` that the scan's workspace has resolved before (its DNS history)."""
    from argus.collect import resolver

    try:
        names = await resolver.names_under(domain)
    except Exception:  # the history is a bonus: never fail a lookup over it
        logger.debug("Reading the DNS history failed", exc_info=True)
        return set()
    if names:
        costs.answered("dns_history", "local")
    return names
