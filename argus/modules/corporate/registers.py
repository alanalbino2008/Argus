"""Free company registers and public records: GLEIF (who owns whom), the SEC, and the Offshore Leaks.

**GLEIF**, the Global Legal Entity Identifier Foundation, keeps the LEI register: every company
that trades financial instruments anywhere has a 20-character LEI. It records the legal name,
registered and head-office addresses, jurisdiction and status, and **ownership**: the direct
parent and the ultimate parent. Free, no key.

**SEC EDGAR**: US-listed companies, with their filing identifier (CIK), state of incorporation,
business type, addresses, former names and recent filings. Free, no key; the SEC asks every
caller to identify itself with an organisation name and contact email
(``ARGUS_SEC_USER_AGENT``).

**ICIJ Offshore Leaks**: the International Consortium of Investigative Journalists' database of
offshore companies and the people behind them, from the Panama, Paradise and Pandora Papers and
other leaks. Free; licensed under the Open Database Licence, so results credit ICIJ. Appearing in
it is not evidence of wrongdoing: many offshore structures are legal.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote

from argus.collect import local
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.core.settings import get_settings
from argus.intel import watchlists
from argus.intel.names import similarity
from argus.modules.base import BaseModule
from argus.modules.corporate import company_name, person_name

MATCH = 0.92


# ---------------------------------------------------------------------------- GLEIF
def _lei_record(data: dict[str, Any]) -> dict[str, Any]:
    attrs = data.get("attributes") or {}
    entity = attrs.get("entity") or {}

    def address(a: dict[str, Any] | None) -> str:
        a = a or {}
        return ", ".join(
            str(p) for p in [*(a.get("addressLines") or []), a.get("city"), a.get("postalCode"), a.get("country")] if p
        )

    return {k: v for k, v in {
        "lei": attrs.get("lei") or data.get("id"), "legal_name": (entity.get("legalName") or {}).get("name"),
        "jurisdiction": entity.get("jurisdiction"), "entity_status": entity.get("status"),
        "registered_address": address(entity.get("legalAddress")), "head_office": address(entity.get("headquartersAddress")),
        "registered_as": entity.get("registeredAs"), "lei_status": (attrs.get("registration") or {}).get("status"),
    }.items() if v}  # fmt: skip


class GleifModule(BaseModule):
    name = "gleif"
    description = "Global LEI register: legal name, addresses, jurisdiction and parent companies (free)"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.ORGANIZATION]
    third_party_safe = True
    attack_techniques = ("T1591.002",)  # business relationships

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.ORGANIZATION and entity.depth <= 1 and bool(get_settings().gleif_url)

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        copy = local.ready("gleif")
        if copy is not None:  # 1.218.0: the local copy of the golden copy first
            hits = await copy.find("gleif", name=entity.value, limit=5)
            hits.sort(
                key=lambda h: (h["data"].get("entity_status") != "ACTIVE", h["data"].get("lei_status") != "ISSUED")
            )
            local.answered("gleif", "local" if hits else "api")
            if hits:
                async for item in self._from_copy(entity, hits[0]):
                    yield item
                return
        else:
            local.answered("gleif", "api")
        base = get_settings().gleif_url.rstrip("/")
        async with session.get(f"{base}/lei-records", params={"filter[fulltext]": entity.value, "page[size]": "5"},
                               headers={"Accept": "application/vnd.api+json"}) as resp:  # fmt: skip
            if resp.status != 200:
                return
            records = (await resp.json(content_type=None)).get("data") or []
        best = max(((similarity(entity.value, _lei_record(r).get("legal_name", ""), kind="company"), r) for r in records),
                   key=lambda pair: pair[0], default=(0.0, None))  # fmt: skip
        if best[1] is None or best[0] < MATCH:
            return
        record = _lei_record(best[1])
        entity.metadata.update({**record, "lei_url": f"https://search.gleif.org/#/record/{record['lei']}"})
        for relation in ("direct-parent", "ultimate-parent"):
            async with session.get(f"{base}/lei-records/{record['lei']}/{relation}",
                                   headers={"Accept": "application/vnd.api+json"}) as resp:  # fmt: skip
                if resp.status != 200:
                    continue
                parent = _lei_record((await resp.json(content_type=None)).get("data") or {})
            if not parent.get("legal_name") or parent.get("lei") == record["lei"]:
                continue
            for item in self._parent(entity, parent, relation):
                yield item

    def _parent(self, entity: Entity, parent: dict[str, Any], relation: str) -> list[Entity | Relation]:
        name = company_name(parent["legal_name"])
        org = Entity.create(EntityType.ORGANIZATION, name, label=name, metadata=parent, source_module=self.name,
                            confidence=0.95, depth=entity.depth + 1)  # fmt: skip
        return [org, Relation.create(entity.id, org.id, RelationType.SUBSIDIARY_OF,
                                     label="Direct parent" if relation == "direct-parent" else "Ultimate parent")]  # fmt: skip

    async def _from_copy(self, entity: Entity, hit: dict[str, Any]) -> AsyncIterator[Entity | Relation]:
        record = {k: hit["data"][k] for k in LEI_FIELDS if hit["data"].get(k)}
        entity.metadata.update({**record, "lei_url": f"https://search.gleif.org/#/record/{record['lei']}",
                                "lei_copy": local.credit(hit)})  # fmt: skip
        links = local.ready("gleif_parents")
        if links is None:
            return
        copy = local.ready("gleif")
        for link in await links.linked("gleif_parents", record["lei"]):
            d = link["data"]
            if d.get("relation") not in ("direct-parent", "ultimate-parent") or d.get("status", "ACTIVE") != "ACTIVE":
                continue
            found = await copy.find("gleif", record_id=d["parent"]) if copy is not None else []
            if not found or d["parent"] == record["lei"]:
                continue
            parent = {k: found[0]["data"][k] for k in LEI_FIELDS if found[0]["data"].get(k)}
            for item in self._parent(entity, parent, d["relation"]):
                yield item


LEI_FIELDS = ("lei", "legal_name", "jurisdiction", "entity_status", "registered_address", "head_office",
              "registered_as", "lei_status")  # fmt: skip


# ---------------------------------------------------------------------------- SEC EDGAR
_tickers: dict[str, Any] = {"loaded": 0.0, "rows": []}


class SecEdgarModule(BaseModule):
    name = "sec_edgar"
    description = "SEC EDGAR: US-listed companies' filing ID, incorporation, addresses, former names, filings (free)"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.ORGANIZATION]
    requires_settings = ("sec_user_agent",)
    third_party_safe = True
    attack_techniques = ("T1591",)

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.ORGANIZATION and entity.depth <= 1

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        headers = {"User-Agent": get_settings().sec_user_agent, "Accept": "application/json"}
        copy = local.ready("sec")
        if copy is not None:  # 1.218.0: the company list from the local copy, matched by name
            hits = await copy.find("sec", name=entity.value, limit=1)
            local.answered("sec", "local")
            if not hits:
                return
            best: tuple[float, int, Any] = (
                1.0,
                int(hits[0]["record_id"]),
                (hits[0]["data"].get("tickers") or [None])[0],
            )
        else:
            local.answered("sec", "api")
            found = await self._from_list(entity, session, headers)
            if found is None:
                return
            best = found
        cik = f"{best[1]:010d}"
        async with session.get(f"https://data.sec.gov/submissions/CIK{cik}.json", headers=headers) as resp:
            if resp.status != 200:
                return
            sub = await resp.json(content_type=None)
        recent = (sub.get("filings") or {}).get("recent") or {}
        filings = [
            {"form": f, "date": d}
            for f, d in zip(recent.get("form") or [], recent.get("filingDate") or [], strict=False)
        ][:10]
        business = (sub.get("addresses") or {}).get("business") or {}
        entity.metadata.update({k: v for k, v in {
            "sec_cik": cik, "ticker": best[2], "sec_name": sub.get("name"), "sic": sub.get("sicDescription"),
            "state_of_incorporation": sub.get("stateOfIncorporation"),
            "business_address": ", ".join(str(business.get(k)) for k in ("street1", "city", "stateOrCountry", "zipCode")
                                          if business.get(k)),
            "former_names": [n.get("name") for n in sub.get("formerNames") or [] if n.get("name")],
            "recent_filings": filings, "sec_url": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}",
        }.items() if v})  # fmt: skip
        return
        yield  # pragma: no cover - this module only enriches the company

    async def _from_list(self, entity: Entity, session: HttpClient,
                         headers: dict[str, str]) -> tuple[float, int, Any] | None:  # fmt: skip
        """The best match in the SEC's company list (fetched once a day per process), or None."""
        if time.monotonic() - _tickers["loaded"] > 86400 or not _tickers["rows"]:
            async with session.get("https://www.sec.gov/files/company_tickers.json", headers=headers) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
            _tickers["rows"] = [
                (str(v.get("title", "")), int(v.get("cik_str", 0)), v.get("ticker")) for v in data.values()
            ]
            _tickers["loaded"] = time.monotonic()
        best = max(((similarity(entity.value, title, kind="company"), cik, ticker) for title, cik, ticker in _tickers["rows"]),
                   key=lambda row: row[0], default=(0.0, 0, None))  # fmt: skip
        return best if best[0] >= MATCH else None


# ---------------------------------------------------------------------------- SEC insiders (a person)
FILER = re.compile(r"^(.*?)\s*(?:\(([A-Z0-9.\-, ]{1,20})\)\s*)?\(CIK (\d{10})\)\s*$")
INSIDER_FORMS = {"3": "first holding report", "4": "change in holdings", "5": "annual holdings report"}


def _edgar_person(raw: str) -> str:
    """EDGAR writes people "Surname Given Middle": return "Given Middle Surname"."""
    words = raw.split()
    return person_name(" ".join([*words[1:], words[0]]) if len(words) > 1 else raw)


def insider_filings(name: str, hits: list[dict[str, Any]]) -> dict[str, Any]:
    """Who filed insider reports under this name, and about which companies.

    Each SEC Form 3, 4 or 5 names the reporting person (an officer, director or 10% owner)
    and the company. EDGAR writes people "Surname Given", which matching tolerates. Returns
    ``{"filers": {cik: name}, "companies": {cik: {...}}}``; more than one filer CIK means
    more than one person of this name has filed.
    """
    filers: dict[str, str] = {}
    companies: dict[str, dict[str, Any]] = {}
    for hit in hits:
        src = hit.get("_source") or {}
        parsed = [m.groups() for n in src.get("display_names") or [] if (m := FILER.match(str(n)))]
        mine = [p for p in parsed if similarity(name, p[0], kind="person") >= MATCH]
        if not mine:
            continue
        for p in mine:
            filers.setdefault(p[2], _edgar_person(p[0]))
        when = str(src.get("file_date") or "")[:10]
        form = str(src.get("form") or (src.get("root_forms") or [""])[0])
        for title, ticker, cik in parsed:
            if any(cik == p[2] for p in mine) or not title:
                continue
            c = companies.setdefault(cik, {"name": company_name(title), "cik": cik, "ticker": None, "filings": 0,
                                           "first": when, "last": when, "forms": [], "filer_ciks": [],
                                           "states": []})  # fmt: skip
            c["ticker"] = c["ticker"] or (ticker.split(",")[0].strip() if ticker else None)
            c["filings"] += 1
            c["first"] = min(c["first"] or when, when or c["first"])
            c["last"] = max(c["last"], when)
            if form and form not in c["forms"]:
                c["forms"].append(form)
            for p in mine:
                if p[2] not in c["filer_ciks"]:
                    c["filer_ciks"].append(p[2])
            for st in src.get("biz_states") or []:
                if st and st not in c["states"]:
                    c["states"].append(st)
    return {"filers": filers, "companies": companies}


class SecInsidersModule(BaseModule):
    name = "sec_insiders"
    description = "SEC EDGAR insider filings: US-listed companies where someone of this name is an officer, director or 10% owner (free)"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    requires_settings = ("sec_user_agent",)
    third_party_safe = True
    attack_techniques = ("T1591.004", "T1589.003")

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and len(entity.value.split()) >= 2

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        headers = {"User-Agent": get_settings().sec_user_agent, "Accept": "application/json"}
        params = {"q": f'"{entity.value.strip()}"', "forms": ",".join(INSIDER_FORMS)}
        async with session.get("https://efts.sec.gov/LATEST/search-index", params=params, headers=headers) as resp:
            if resp.status != 200:
                return
            hits = ((await resp.json(content_type=None)).get("hits") or {}).get("hits") or []
        found = insider_filings(entity.value, hits)
        if not found["filers"]:
            return
        several = len(found["filers"]) > 1
        entity.metadata["sec_insider"] = {
            "filers": [{"cik": cik, "name": n, "url": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}"}
                       for cik, n in found["filers"].items()],
            "note": "more than one SEC filer has this name" if several else "",
        }  # fmt: skip
        how = "same name only: check it is the same person" + (
            " (more than one SEC filer has this name)" if several else ""
        )
        for c in sorted(found["companies"].values(), key=lambda c: c["last"], reverse=True)[:15]:
            meta = {k: v for k, v in {
                "sec_cik": c["cik"], "ticker": c["ticker"], "country": "US", "state": ", ".join(c["states"]) or None,
                "sec_url": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={c['cik']}",
                "insider_filings": {"count": c["filings"], "first": c["first"], "last": c["last"], "forms": c["forms"]},
                "matched_person": {"name": found["filers"][c["filer_ciks"][0]], "filer_cik": c["filer_ciks"][0], "how": how},
            }.items() if v}  # fmt: skip
            org = Entity.create(EntityType.ORGANIZATION, c["name"], label=c["name"], metadata=meta,
                                source_module=self.name, confidence=0.6, depth=entity.depth + 1)  # fmt: skip
            yield org
            span = c["first"][:4] if c["first"][:4] == c["last"][:4] else f"{c['first'][:4]}-{c['last'][:4]}"
            yield Relation.create(entity.id, org.id, RelationType.OFFICER_OF, confidence=0.6,
                                  label=f"SEC insider filer ({span})")  # fmt: skip


# ---------------------------------------------------------------------------- ICIJ Offshore Leaks
class OffshoreLeaksModule(BaseModule):
    name = "offshore_leaks"
    description = "ICIJ Offshore Leaks Database (Panama, Paradise, Pandora Papers...): people and companies named"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON, EntityType.ORGANIZATION]
    third_party_safe = True
    attack_techniques = ("T1593",)

    def can_handle(self, entity: Entity) -> bool:
        return (
            entity.type in self.supported_entity_types and entity.depth <= 1 and bool(get_settings().offshore_leaks_url)
        )

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        base = get_settings().offshore_leaks_url.rstrip("/")
        person = entity.type == EntityType.PERSON
        queries = {"q0": {"query": entity.value, "type": "Officer" if person else "Entity", "limit": 5}}
        async with session.get(f"{base}/api/v1/reconcile", params={"queries": json.dumps(queries)}) as resp:
            if resp.status != 200:
                return
            results = ((await resp.json(content_type=None)).get("q0") or {}).get("result") or []
        hits = []
        for r in results:
            score = similarity(entity.value, str(r.get("name", "")), kind="person" if person else "company")
            if score >= MATCH and r.get("id"):
                hits.append({"name": r.get("name"), "score": score, "id": str(r["id"]),
                             "url": f"{base}/nodes/{quote(str(r['id']), safe='')}"})  # fmt: skip
        if hits:
            entity.metadata["offshore_leaks"] = hits[:5]
            entity.metadata["offshore_leaks_credit"] = "ICIJ Offshore Leaks Database (ODbL)"
        return
        yield  # pragma: no cover - this module only enriches


# ---------------------------------------------------------------------------- sanctions by name
def differences(known: dict[str, Any], listed: dict[str, str]) -> list[str]:
    """What we know about someone that contradicts a listing: a different birth year or nationality."""
    out = []
    born = re.search(r"\b(19|20)\d{2}\b", str(known.get("born") or ""))
    listed_years = set(re.findall(r"\b(?:19|20)\d{2}\b", listed.get("Date of birth", "")))
    if born and listed_years and born.group(0) not in listed_years:
        out.append(f"Born {born.group(0)}, but the listed person was born {', '.join(sorted(listed_years))}")
    nationality = str(known.get("nationality") or "").strip().lower()
    listed_nat = listed.get("Nationality", "").lower()
    if nationality and listed_nat and nationality[:4] not in listed_nat and listed_nat[:4] not in nationality:
        out.append(f"Nationality {known['nationality']}, but the listed person's is {listed['Nationality']}")
    return out


class SanctionsScreenModule(BaseModule):
    name = "sanctions_screen"
    description = "Screens people and companies against the US (OFAC), UK, UN, EU, Canadian, Swiss and Australian sanctions lists by name"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON, EntityType.ORGANIZATION]
    third_party_safe = True
    attack_techniques = ("T1593",)
    enrichment = True

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        await watchlists.load(session)
        kind = "person" if entity.type == EntityType.PERSON else "company"
        matches = watchlists.screen(entity.value, kind=kind)
        for match in matches:
            conflicts = differences(entity.metadata, match.get("details") or {})
            if conflicts:
                match["conflicts"] = conflicts  # details that point to a different person
        if matches:
            entity.metadata["sanction_matches"] = matches
        return
        yield  # pragma: no cover - this module only enriches
