"""Commercial people data, under the customer's own contract: People Data Labs' person enrichment.

Data brokers hold contact details, job histories and linked accounts collected from many sources. Using them
about a person needs a lawful basis (in the UK and EU) or a permissible purpose (in the US), so this source
runs only when both hold:

* the owner has set their own People Data Labs key (``ARGUS_PDL_API_KEY``, or the owner console), under
  their own contract with People Data Labs; and
* the investigator has recorded, on the person, the lawful basis for using it (fraud, a legal claim,
  regulated due diligence, tracing a debtor, safeguarding, or the person's consent). Recording it is audited.

The answer is one record to check, never a finding: brokers mix people up. What it lists (addresses,
phone numbers, accounts, employers) can be searched by hand once checked.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, ClassVar

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.core.settings import get_settings
from argus.intel import paid_lookups
from argus.modules.base import BaseModule

PDL = "https://api.peopledatalabs.com/v5/person/enrich"
MIN_LIKELIHOOD = 6  # People Data Labs' own match score, 1-10: below 6 is too often someone else


def _key() -> str:
    key = get_settings().pdl_api_key
    return key.get_secret_value() if key is not None else ""


def _likelihood(body: Any) -> int:
    try:
        return int(body.get("likelihood") or 0) if isinstance(body, dict) else 0
    except (TypeError, ValueError):
        return 0


def _values(items: Any, field: str | None = None) -> list[str]:
    out = []
    for item in items if isinstance(items, list) else []:
        value = item.get(field) if field and isinstance(item, dict) else item
        if isinstance(value, str) and value.strip() and value.strip() not in out:
            out.append(value.strip())
    return out


def as_record(data: dict[str, Any], likelihood: int, basis: str) -> dict[str, Any]:
    emails = _values(data.get("emails"), "address") or _values(data.get("personal_emails"))
    phones = _values(data.get("phone_numbers"))
    profiles = [p if p.startswith("http") else f"https://{p}" for p in _values(data.get("profiles"), "url")]
    jobs = [", ".join(x for x in (str((j.get("title") or {}).get("name") or ""),
                                  str((j.get("company") or {}).get("name") or "")) if x)
            for j in data.get("experience") or [] if isinstance(j, dict)]  # fmt: skip
    jobs = [j for j in jobs if j][:5]
    town = str(data.get("location_locality") or "").title()
    about = f"People Data Labs match (likelihood {likelihood}/10)"
    if data.get("job_title") or data.get("job_company_name"):
        about += f": {', '.join(str(x) for x in (data.get('job_title'), data.get('job_company_name')) if x)}"
    counts = [f"{len(emails)} email{'s' if len(emails) != 1 else ''}" if emails else "",
              f"{len(phones)} phone{'s' if len(phones) != 1 else ''}" if phones else "",
              f"{len(profiles)} account{'s' if len(profiles) != 1 else ''}" if profiles else ""]  # fmt: skip
    if any(counts):
        about += f"; lists {', '.join(c for c in counts if c)}"
    return {k: v for k, v in {
        "register": "Commercial people data (People Data Labs)", "name": data.get("full_name"), "about": about,
        "likelihood": likelihood, "basis": basis, "town": town, "state": data.get("location_region"),
        "location": data.get("location_name"), "employer": data.get("job_company_name"),
        "job_title": data.get("job_title"), "emails": emails[:10], "phone": phones[0] if phones else None,
        "phones": phones[:10], "profiles": profiles[:15], "jobs": jobs,
        "education": _values([(e.get("school") or {}) for e in data.get("education") or [] if isinstance(e, dict)],
                             "name")[:5],
        "birth_year": data.get("birth_year"), "date": str(data.get("job_last_updated") or "")[:10],
    }.items() if v not in (None, "", [])}  # fmt: skip


class PeopleDataModule(BaseModule):
    name = "people_data"
    description = ("Commercial people data from People Data Labs, with your own key, only for people whose "
                   "investigator recorded a lawful basis")  # fmt: skip
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True
    attack_techniques = ("T1589.002", "T1589.003", "T1597.002")
    rate_limits: ClassVar[dict[str, float]] = {"api.peopledatalabs.com": 1.0}
    requires_settings = ("pdl_api_key",)

    @classmethod
    def is_configured(cls) -> bool:
        return bool(_key())

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and len(entity.value.split()) >= 2

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        hints = config.hints or {}
        basis = str(hints.get("people_data_basis") or "")
        key = self.secret("pdl_api_key")  # registered so a recorded error never shows it
        if not basis or not key:  # no recorded lawful basis: the broker is not asked
            return
        params: dict[str, str] = {"name": " ".join(entity.value.split()), "min_likelihood": str(MIN_LIKELIHOOD),
                                  "titlecase": "true"}  # fmt: skip
        if hints.get("city"):
            params["locality"] = str(hints["city"])
        if hints.get("employer"):
            params["company"] = str(hints["employer"])
        try:  # counted against the workspace's monthly limit before People Data Labs is asked
            reservation = await paid_lookups.reserve(self.name, int(get_settings().pdl_monthly_lookups or 0))
        except paid_lookups.Refused as exc:
            self.report_error("People Data Labs", f"not asked: {exc}")
            return
        except Exception as exc:  # the count could not be checked: not asked, rather than charged unchecked
            self.report_error(
                "People Data Labs", f"not asked: the monthly limit could not be checked ({type(exc).__name__})"
            )
            return
        charged = False
        try:
            async with session.get(PDL, params=params, headers={"X-Api-Key": key}) as resp:
                if resp.status == 404:  # no match at that likelihood (not charged)
                    return
                if resp.status != 200:
                    self.report_error("People Data Labs", f"HTTP {resp.status}")
                    return
                charged = True  # People Data Labs charges for every match it returns
                body = await resp.json(content_type=None)
        finally:
            await paid_lookups.settle(reservation, charged=charged)
        data = body.get("data") if isinstance(body, dict) else None
        likelihood = _likelihood(body)
        if isinstance(data, dict) and likelihood >= MIN_LIKELIHOOD:
            entity.metadata["people_data"] = [as_record(data, likelihood, basis)]
        return
        yield  # pragma: no cover - this module only adds a record to the person
