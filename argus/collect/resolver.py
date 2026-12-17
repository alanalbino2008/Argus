"""The DNS resolver modules use (1.215.0): dnspython's, reporting each answer to the DNS history.

Kept apart from :mod:`argus.collect.dns_history`, which needs the database: modules import this, and the
storage package imports the modules (through the engine).
"""

from __future__ import annotations

import logging
from contextvars import ContextVar
from typing import Any, Protocol

import dns.asyncresolver
import dns.rdatatype

logger = logging.getLogger("argus.dns_history")
# Who looked a name up, when it isn't a module run (a module run names itself).
current_source: ContextVar[str | None] = ContextVar("argus_dns_source", default=None)


class Recorder(Protocol):
    def observe_answer(self, answer: Any) -> None: ...

    async def names_under(self, domain: str) -> set[str]: ...


_recorder: Recorder | None = None


def install(recorder: Recorder | None) -> None:
    """Make ``recorder`` the one :class:`ObservedResolver` reports to (None: record nothing)."""
    global _recorder
    _recorder = recorder


def uninstall(recorder: Recorder) -> None:
    """Stop reporting to ``recorder`` (if another server installed its own since, that one stays)."""
    if _recorder is recorder:
        install(None)


def installed() -> Recorder | None:
    return _recorder


async def names_under(domain: str) -> set[str]:
    """Names under ``domain`` the running scan's workspace saw before (1.222.0); empty without a history."""
    history = _recorder
    return await history.names_under(domain) if history is not None else set()


class ObservedResolver(dns.asyncresolver.Resolver):
    """A dnspython resolver whose answers go into the workspace's DNS history (when one is kept)."""

    async def resolve(self, qname: Any, rdtype: Any = dns.rdatatype.A, *args: Any, **kwargs: Any) -> Any:
        answer = await super().resolve(qname, rdtype, *args, **kwargs)
        history = _recorder
        if history is not None:
            try:
                history.observe_answer(answer)
            except Exception:  # recording never breaks a lookup
                logger.debug("Recording a DNS answer failed", exc_info=True)
        return answer
