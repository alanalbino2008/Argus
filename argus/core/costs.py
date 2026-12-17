"""What one search cost (1.221.0): requests to outside sources, paid lookups, and lookups answered locally.

Argus 2.0's Phase 2 moves collection in-house (the CT follower, DNS history, the Argus Index, sanctions lists,
register copies, the gazetteer) so that a search costs less: fewer requests to other people's services, fewer
paid lookups, fewer rate limits hit. This ledger is how that is measured, scan by scan.

The engine opens a :class:`SearchCost` for each scan and puts it in a context variable, which the scan's workers
and modules inherit. Without one (a lookup outside a scan) nothing is counted. The scan's outbound requests are
counted by its HTTP client as before (``http_stats.requests``); this adds:

* ``local``: lookups a local copy answered, by source ("companies_house", "gleif", "sec", "geonames"...);
* ``api``: lookups that went to the live source because the copy had nothing (or isn't loaded);
* ``paid``: lookups a paid source charged for, by source ("people_data", "serper"...).
"""

from __future__ import annotations

from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SearchCost:
    local: Counter[str] = field(default_factory=Counter)
    api: Counter[str] = field(default_factory=Counter)
    paid: Counter[str] = field(default_factory=Counter)
    _reserved: dict[str, str] = field(default_factory=dict)
    # Answers shared by the scan's modules, so a source is asked once per scan (1.222.0: Cert Spotter).
    shared: dict[Any, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"local": dict(self.local), "api": dict(self.api), "paid": dict(self.paid)}


current: ContextVar[SearchCost | None] = ContextVar("argus_search_cost", default=None)


def answered(source: str, by: str) -> None:
    """A lookup answered by the local copy ("local") or the live source ("api")."""
    cost = current.get()
    if cost is None:
        return
    if by == "local":
        cost.local[source] += 1
    elif by == "api":
        cost.api[source] += 1


def reserved(reservation: str | None, provider: str) -> None:
    cost = current.get()
    if cost is not None and reservation is not None:
        cost._reserved[reservation] = provider


def settled(reservation: str | None, *, charged: bool) -> None:
    cost = current.get()
    if cost is None or reservation is None:
        return
    provider = cost._reserved.pop(reservation, None)
    if provider and charged:
        cost.paid[provider] += 1
