"""Local copies of open registers, as modules see them (1.218.0).

Modules ask here first and fall back to the register's live API when the copy isn't loaded or has nothing.
Kept apart from :mod:`argus.collect.registers`, which needs the database: modules import this, and the storage
package imports the modules (through the engine).
"""

from __future__ import annotations

from typing import Any, Protocol

from argus.core import costs
from argus.observability.metrics import REGISTER_LOOKUPS


class LocalRegisters(Protocol):
    def is_ready(self, register: str) -> bool: ...

    async def find(
        self, register: str, *, name: str | None = None, record_id: str | None = None, limit: int = 5
    ) -> list[dict[str, Any]]: ...

    async def linked(self, register: str, link_id: str, *, limit: int = 50) -> list[dict[str, Any]]: ...


_store: LocalRegisters | None = None


def install(store: LocalRegisters | None) -> None:
    global _store
    _store = store


def uninstall(store: LocalRegisters) -> None:
    if _store is store:
        install(None)


def ready(register: str) -> LocalRegisters | None:
    """The local copies, if ``register`` has been imported at least once; otherwise None (use the API)."""
    store = _store
    return store if store is not None and store.is_ready(register) else None


def answered(register: str, by: str) -> None:
    """Count who answered a lookup ("local" or "api"): how many live calls the copies save."""
    REGISTER_LOOKUPS.labels(register=register, answered_by=by).inc()
    costs.answered(register, by)  # and against the scan it is part of (1.221.0)


def credit(record: dict[str, Any]) -> str:
    """The line shown under data from a local copy: where it came from, as of when, and its licence."""
    return (
        f"{record.get('publisher', '')} bulk data as of {record.get('as_of', '')}, {record.get('licence', '')}".strip()
    )
