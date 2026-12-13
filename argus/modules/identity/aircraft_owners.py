"""Aircraft registered to a person, from the FAA's US civil aircraft register (see
:mod:`argus.intel.aircraft_register`). Off unless ``ARGUS_FAA_REGISTRY_URL`` or ``ARGUS_FAA_REGISTRY_FILE`` is
set. Each aircraft is a record to check: names are shared."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import ClassVar

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.intel import aircraft_register as faa
from argus.modules.base import BaseModule


class AircraftOwnersModule(BaseModule):
    name = "aircraft_owners"
    description = "US civil aircraft register (FAA): aircraft registered to a person, with the registered address"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True  # the register is downloaded whole: no name is sent anywhere
    attack_techniques = ("T1589.003", "T1591.001")
    timeout_factor = 3.0  # the first run downloads the register

    @classmethod
    def is_configured(cls) -> bool:
        return faa.configured()

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and 2 <= len(entity.value.split()) <= 6

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        master = await faa.ensure(session)
        if master is None:
            self.report_error("FAA register", "not downloaded or not found")
            return
        records = await asyncio.to_thread(faa.search_file, master, " ".join(entity.value.split()))
        if records:
            city = str((config.hints or {}).get("city") or "").lower()
            records.sort(key=lambda r: bool(city) and city == str(r.get("town") or "").lower(), reverse=True)
            entity.metadata["aircraft"] = records
        return
        yield  # pragma: no cover - this module only adds records to the person
