"""Professional registers: the official lists of licensed doctors, nurses, solicitors, financial advisers...

Regulated professions must be on a public register, with the person's name, where they practise and since
when. A match is strong evidence of a career, an employer and a town, from an official source. This module
looks in:

* **the US NPI Registry** (every US doctor, nurse, therapist, pharmacist and other healthcare provider),
  through its free official API: the person's credentials, specialty, licence, practice town and
  phone number, and when they were registered;
* **the UK registers**, through the web search engines: the FCA Financial Services Register, the Law
  Society's Find a Solicitor and the SRA, the GMC (doctors), NMC (nurses and midwives), HCPC, GDC
  (dentists), GPhC (pharmacists), the Architects Register, RICS and ICAEW. These registers have no open
  API, so their published pages are searched for the exact name.

Names are shared, so each match is a record to check, never an identification. A US register entry is kept
only when it is in the known town (or, with no town known, when the name is rare enough that few people
have it). Only the NPI Registry and the search engines are asked, never the person.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import urlsplit

from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.modules.base import BaseModule
from argus.modules.identity.person_dorks import any_site
from argus.modules.identity.web_mentions import mention_entities, name_pattern

NPI_API = "https://npiregistry.cms.hhs.gov/api/"
NPI_PAGE = "https://npiregistry.cms.hhs.gov/provider-view/{}"
NPI_LIMIT = 50
RARE = 5  # with no known town, a US register entry is kept only when no more people than this share the name
MAX_RECORDS = 10
UK_REGISTERS = ("register.fca.org.uk", "solicitors.lawsociety.org.uk", "sra.org.uk", "gmc-uk.org", "nmc.org.uk",
                "hcpc-uk.org", "gdc-uk.org", "pharmacyregulation.org", "architects-register.org.uk", "rics.org",
                "icaew.com")  # fmt: skip
REGISTER_NAMES = {"register.fca.org.uk": "FCA Financial Services Register", "lawsociety.org.uk": "Find a Solicitor",
                  "sra.org.uk": "Solicitors Regulation Authority", "gmc-uk.org": "GMC medical register",
                  "nmc.org.uk": "NMC register", "hcpc-uk.org": "HCPC register", "gdc-uk.org": "GDC dental register",
                  "pharmacyregulation.org": "GPhC pharmacy register", "architects-register.org.uk": "Architects Register",
                  "rics.org": "RICS", "icaew.com": "ICAEW"}  # fmt: skip
MAX_UK = 10


def _title(value: Any) -> str:
    return " ".join(str(value or "").split()).title()


def npi_record(row: dict[str, Any]) -> dict[str, Any] | None:
    """A provider in the NPI Registry as a record: who, what they do, where, since when."""
    number = str(row.get("number") or "")
    basic = row.get("basic") or {}
    if not re.fullmatch(r"\d{10}", number) or str(row.get("enumeration_type")) != "NPI-1":
        return None  # organisations are NPI-2: a person only
    name = " ".join(_title(basic.get(k)) for k in ("first_name", "middle_name", "last_name") if basic.get(k))
    taxonomies = [t for t in row.get("taxonomies") or [] if isinstance(t, dict)]
    primary = next((t for t in taxonomies if t.get("primary")), taxonomies[0] if taxonomies else {})
    addresses = [a for a in row.get("addresses") or [] if isinstance(a, dict)]
    practice = next((a for a in addresses if a.get("address_purpose") == "LOCATION"), addresses[0] if addresses else {})
    town = _title(practice.get("city"))
    state = str(practice.get("state") or "")
    specialty = str(primary.get("desc") or "")
    credential = str(basic.get("credential") or "").strip()
    licence = f"{primary.get('state')} licence {primary.get('license')}" if primary.get("license") else ""
    return {
        "url": NPI_PAGE.format(number),
        "name": name,
        "date": str(basic.get("enumeration_date") or "")[:10],
        "about": f"{name}{f', {credential}' if credential else ''}: {specialty or 'healthcare provider'}",
        "summary": " ".join(
            x
            for x in (
                f"Practises in {town}, {state}." if town else "",
                licence and f"{licence}.",
                f"Phone {practice['telephone_number']}." if practice.get("telephone_number") else "",
                "Active." if basic.get("status") == "A" else "Deactivated.",
            )
            if x
        ),
        "register": "US NPI Registry",
        "town": town,
        "towns": sorted({_title(a.get("city")).lower() for a in addresses if a.get("city")}),
        "state": state,
        "specialty": specialty,
        "credential": credential,
        "npi": number,
        "phone": practice.get("telephone_number"),
    }


class ProfessionalRegistersModule(BaseModule):
    name = "professional_registers"
    description = (
        "Official registers of licensed professionals: the US NPI Registry (healthcare) and the UK registers "
        "of financial advisers, solicitors, doctors, nurses, dentists, pharmacists, architects and accountants"
    )
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True  # asks the NPI Registry and the search engines only
    attack_techniques = ("T1589.003",)
    rate_limits: ClassVar[dict[str, float]] = {"npiregistry.cms.hhs.gov": 2.0}

    def can_handle(self, entity: Entity) -> bool:
        return super().can_handle(entity) and entity.depth == 0

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        name = " ".join(entity.value.replace('"', " ").split())
        words = name.split()
        if len(words) < 2 or len(name) > 80:
            return
        town = str((config.hints or {}).get("city") or "").strip().lower()
        records = await self._npi(session, words[0], words[-1], town)
        if records:
            entity.metadata["professional_records"] = records
        if available("web_search"):
            for item in await self._uk(session, name, entity):
                yield item

    async def _npi(self, session: HttpClient, first: str, last: str, town: str) -> list[dict[str, Any]]:
        params: dict[str, str] = {"version": "2.1", "first_name": first, "last_name": last, "enumeration_type": "NPI-1",
                  "limit": str(NPI_LIMIT)}  # fmt: skip
        if town:
            params["city"] = town  # the registry filters by town itself: a common name's first page may not reach it
        try:
            async with session.get(NPI_API, params=params) as resp:
                if resp.status != 200:
                    self.report_error("NPI Registry", f"answered {resp.status}")
                    return []
                data = await resp.json(content_type=None)
        except Exception as exc:  # a network error: the other sources still run
            self.report_error("NPI Registry", exc)
            return []
        if not isinstance(data, dict) or data.get("Errors"):
            return []
        records = [r for r in (npi_record(x) for x in data.get("results") or [] if isinstance(x, dict)) if r]
        if town:
            return [r for r in records if town in r["towns"]][:MAX_RECORDS]  # a practice or mailing address there
        return records if len(records) <= RARE else []  # a common name, nowhere to narrow it to: not worth showing

    async def _uk(self, session: HttpClient, name: str, entity: Entity) -> list[Entity | Relation]:
        query = any_site(f'"{name}"', UK_REGISTERS)
        try:
            answer = await lookup(session, "web_search", "web", {"q": query})
        except ConnectError as exc:
            self.report_error("web_search", exc.detail)
            return []
        pattern = name_pattern(name)
        out: list[Entity | Relation] = []
        kept = 0
        for r in (answer.get("web") or {}).get("results") or []:
            url = str(r.get("url") or "")
            title = str(r.get("title") or "")[:200]
            snippet = re.sub(r"<[^>]+>", "", str(r.get("description") or ""))[:400]
            host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
            register = next((v for k, v in REGISTER_NAMES.items() if host == k or host.endswith("." + k)), "")
            if not register or not pattern.search(f"{title} {snippet}"):
                continue  # not on a register, or not this name
            mention = {"url": url, "title": title, "snippet": f"{register}: {snippet}", "kind": "professional register",
                       "age": r.get("age"), "query": query, "engines": r.get("engines") or []}  # fmt: skip
            out += mention_entities(self.name, entity, mention)
            kept += 1
            if kept >= MAX_UK:
                break
        return out
