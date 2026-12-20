"""What a source's daily health check asks it (argus.intel.source_health), kept free of imports from the rest
of Argus so plugins, the loader and the health checks can all use it."""

from __future__ import annotations

from dataclasses import dataclass

from argus.core.models import EntityType


@dataclass(frozen=True)
class Probe:
    """What a source is asked, and where it puts what it finds."""

    type: EntityType
    value: str
    records: str | None = None  # the person's metadata list the source fills, when it adds records
    expect: str = "finds"  # "finds": must find something; "answers": must answer without error
