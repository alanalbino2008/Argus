"""Monthly limits on sources that charge per lookup, per workspace.

People Data Labs (1.195.0) and, from 1.198.0, the search and lookup APIs that charge per request: Brave, Serper,
SerpApi, TinEye, Whoxy and SocialFetch (counted in :func:`argus.accounts.connectors.call_source`, once for each
request, so a web search that asks three engines counts once against each).

The server binds the ledger (:class:`argus.storage.paid_lookup_repo.PaidLookupRepository`) at start-up. A module
reserves a lookup before its request and settles it after: kept when the source charged for it, dropped when it
did not (People Data Labs charges only for a match). The workspace is the one the scan runs for. Outside a
server (a command-line scan) there is no ledger and no limit: the key's owner runs it themselves.
"""

from __future__ import annotations

import logging
from typing import Any

from argus.core import costs
from argus.core.runctx import current_workspace

logger = logging.getLogger(__name__)
DEFAULT_WORKSPACE = "ws_default"
# Each source counted, with the setting that holds its monthly limit per workspace (0: no limit, still counted).
LIMITS = {
    "people_data": "pdl_monthly_lookups",
    "web_search": "brave_monthly_searches",
    "serper": "serper_monthly_searches",
    "serpapi": "serpapi_monthly_searches",
    "tineye": "tineye_monthly_searches",
    "whoxy": "whoxy_monthly_lookups",
    "socialfetch": "socialfetch_monthly_lookups",
}
NAMES = {"people_data": "People Data Labs", "web_search": "Brave Search", "serper": "Serper (Google)",
         "serpapi": "SerpApi", "tineye": "TinEye", "whoxy": "Whoxy", "socialfetch": "SocialFetch"}  # fmt: skip
KEYS = {"people_data": "pdl_api_key", "web_search": "web_search_api_key", "serper": "serper_api_key",
        "serpapi": "serpapi_api_key", "tineye": "tineye_api_key", "whoxy": "whoxy_api_key",
        "socialfetch": "socialfetch_api_key"}  # fmt: skip


def limit_for(provider: str) -> int:
    from argus.core.settings import get_settings

    return int(getattr(get_settings(), LIMITS.get(provider, ""), 0) or 0)


_ledger: Any = None


def bind(ledger: Any) -> None:
    global _ledger
    _ledger = ledger


def unbind(ledger: Any) -> None:
    """At shutdown: forget this server's ledger (its database is closing), unless another has been bound since."""
    global _ledger
    if _ledger is ledger:
        _ledger = None


class Refused(Exception):
    """This workspace has used this month's lookups."""

    def __init__(self, limit: int):
        super().__init__(f"this workspace has used its {limit} lookups for this month")
        self.limit = limit


async def reserve(provider: str, limit: int) -> str | None:
    """A reservation to settle after the request; None when nothing is counted. Raises :class:`Refused`."""
    if _ledger is None:
        return None
    workspace = current_workspace.get() or DEFAULT_WORKSPACE
    reservation = await _ledger.reserve(workspace, provider, limit)
    if reservation is None:
        raise Refused(limit)
    costs.reserved(str(reservation), provider)  # what the scan it is part of cost (1.221.0)
    return str(reservation)


async def settle(reservation: str | None, *, charged: bool) -> None:
    """Never raises: the request has been made, and its answer matters more than the count (a reservation left
    unsettled stops counting after an hour)."""
    costs.settled(reservation, charged=charged)
    if reservation is not None and _ledger is not None:
        try:
            await _ledger.settle(reservation, charged=charged)
        except Exception:
            logger.warning("a paid lookup could not be settled", exc_info=True)
