"""The websites a person registered: WHOIS history searched backwards, by their email address and their name.

Registering a domain asks for the owner's name, email address, town and phone number, and until 2018
(GDPR) most registries published them. Whoxy keeps every version of a domain's WHOIS record it has seen
since 2012, so a search by a person's email address or name finds domains they registered years ago, before
privacy masking hid them: a personal site, an old business, a project under another name. Each domain
leads further (its archived pages, the other addresses on them).

For each domain it records the registration dates, the registrar, and the registrant's name, organisation,
town, country, email address and phone number as published. Each becomes a record candidate:

* **found by a known email address**: the address registered it. Strong, but not proof: anyone can type
  someone else's address into a registration form;
* **found by the name**: only possibly theirs, since names are shared. A registration that also gives the
  known town scores higher.

Confirming one offers its website to search. Only Whoxy is asked, never the domains or the person. It needs
a Whoxy API key (owner console → Data sources): each search uses one Whoxy query.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule
from argus.modules.identity.web_mentions import name_pattern

MAX_DOMAINS = 25
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# What registrars publish instead of the owner's details: not a person.
MASKED = re.compile(r"redacted|privacy|private|proxy|protected|withheld|not disclosed|data protected|"
                    r"gdpr|whoisguard|contact privacy|domains by proxy|perfect privacy|identity protect", re.I)  # fmt: skip
CONTACT_FIELDS = {"full_name": "name", "company_name": "organisation", "city_name": "town", "state_name": "region",
                  "country_name": "country", "email_address": "email", "phone_number": "phone"}  # fmt: skip


def _date(value: Any) -> str:
    text = str(value or "")[:10]
    return text if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text) else ""


def registrant(record: dict[str, Any]) -> dict[str, str]:
    """The registrant's details as published, leaving out what a privacy service put in their place."""
    contact = record.get("registrant_contact") or {}
    out = {}
    for field, name in CONTACT_FIELDS.items():
        value = " ".join(str(contact.get(field) or "").split())[:160]
        if not value or MASKED.search(value):
            continue
        if (name == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", value)) or (
            name == "phone" and sum(c.isdigit() for c in value) < 7
        ):
            continue  # "Select Contact Domain Holder" and the like: a form, not an address
        out[name] = value
    return out


def registrations(rows: list[Any]) -> dict[str, dict[str, Any]]:
    """Whoxy's records by domain: it keeps one per change, so a domain can appear several times."""
    domains: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        domain = str(row.get("domain_name") or "").strip().lower().rstrip(".")
        if not DOMAIN.match(domain):
            continue
        entry = domains.setdefault(domain, {"domain": domain, "created": "", "expires": "", "updated": "",
                                            "registrar": "", "registrant": {}, "records": 0})  # fmt: skip
        entry["records"] += 1
        created, expires, updated = (
            _date(row.get("create_date")),
            _date(row.get("expiry_date")),
            _date(row.get("update_date")),
        )
        if created and (not entry["created"] or created < entry["created"]):
            entry["created"] = created
        entry["expires"] = max(entry["expires"], expires)
        entry["updated"] = max(entry["updated"], updated)
        registrar = row.get("domain_registrar") or {}
        entry["registrar"] = entry["registrar"] or str(registrar.get("registrar_name") or "")[:120]
        for k, v in registrant(row).items():
            entry["registrant"].setdefault(k, v)  # the first record that published it
    return domains


class DomainRegistrationsModule(BaseModule):
    name = "domain_registrations"
    description = (
        "The websites a person registered, now or in the past: WHOIS history searched by their email address "
        "and name (Whoxy; own key)"
    )
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.EMAIL, EntityType.PERSON]
    third_party_safe = True  # asks Whoxy only
    attack_techniques = ("T1596.002",)

    @classmethod
    def is_configured(cls) -> bool:
        return available("whoxy")

    def can_handle(self, entity: Entity) -> bool:
        return super().can_handle(entity) and entity.depth == 0  # a paid query: the person's own details only

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        if entity.type == EntityType.EMAIL:
            value, lookup_name, how = entity.value.strip().lower(), "by_email", "email"
            pattern = None
        else:
            value = " ".join(entity.value.replace('"', " ").split())
            if len(value.split()) < 2 or len(value) > 80:
                return  # a single word matches thousands of registrants
            lookup_name, how, pattern = "by_name", "name", name_pattern(value)
        try:
            answer = await lookup(session, "whoxy", lookup_name, {how: value})
        except ConnectError as exc:
            self.report_error("whoxy", exc.detail)
            return
        if answer.get("not_found"):
            return
        if str(answer.get("status")) != "1":
            reason = answer.get("status_reason") or answer.get("message") or answer.get("error") or "no reason given"
            self.report_error("whoxy", f"Whoxy refused the search: {str(reason)[:200]}")
            return
        found = registrations(answer.get("search_result") or [])
        hints = config.hints or {}
        town = str(hints.get("city") or "").strip().lower()
        kept = []
        for entry in found.values():
            shown = entry["registrant"]
            if pattern is not None and not pattern.search(shown.get("name", "")):
                continue  # a name search also returns organisations and near names
            in_town = bool(town) and town in str(shown.get("town") or "").lower()
            kept.append((not in_town, entry["created"] or "9999", entry))
        entity.metadata["domain_registrations"] = {"searched_by": how, "results": int(answer.get("total_results") or 0),
                                                   "domains": len(kept)}  # fmt: skip
        for _, _, entry in sorted(kept, key=lambda k: (k[0], k[1]))[:MAX_DOMAINS]:
            md = {"registration": {**entry, "found_by": how, "searched": value}, "out_of_scope": True,
                  "origin": f"registered with this {'email address' if how == 'email' else 'name'} (WHOIS history)"}  # fmt: skip
            domain = Entity.create(EntityType.DOMAIN, entry["domain"], label=entry["domain"], source_module=self.name,
                                   confidence=0.8 if how == "email" else 0.4, depth=entity.depth + 1, metadata=md)  # fmt: skip
            yield domain
            when = f" in {entry['created'][:4]}" if entry["created"] else ""
            yield Relation.create(entity.id, domain.id, RelationType.OPERATES, confidence=domain.confidence,
                                  label=f"Registered{when} (WHOIS history)")  # fmt: skip
