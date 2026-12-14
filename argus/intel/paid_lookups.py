"""Monthly limits on sources that charge per lookup (People Data Labs), per workspace.

The server binds the ledger (:class:`argus.storage.paid_lookup_repo.PaidLookupRepository`) at start-up. A module
reserves a lookup before its request and settles it after: kept when the source charged for it, dropped when it
did not (People Data Labs charges only for a match). The workspace is the one the scan runs for. Outside a
server (a command-line scan) there is no ledger and no limit: the key's owner runs it themselves.
"""

from __future__ import annotations

from typing import Any

from argus.core.runctx import current_workspace

DEFAULT_WORKSPACE = "ws_default"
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
    return str(reservation)


async def settle(reservation: str | None, *, charged: bool) -> None:
    if reservation is not None and _ledger is not None:
        await _ledger.settle(reservation, charged=charged)
