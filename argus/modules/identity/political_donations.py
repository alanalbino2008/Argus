"""Political donations: who gave money to parties and candidates, from the official registers.

Donations above a threshold are public by law, with the donor's name and, depending on the country, where
they live and who they work for. That makes them one of the few free, dated records of an ordinary person's
employer and town.

* **United States, the FEC** (``ARGUS_FEC_API_KEY``, a free key from api.data.gov): every contribution of
  more than $200 to a federal candidate or committee, with the donor's city, state, ZIP code, **employer and
  occupation**, the date, the amount and the recipient.
* **United Kingdom, the Electoral Commission** (free, no key): donations to parties and to MPs and other
  regulated donees above £500 (£11,180 to parties centrally), with the donor, the recipient, the amount and
  the date. Individual donors' addresses are not published.

Donations are grouped by the donor as the register describes them (the same name, town and employer), so one
generous donor is one record, not a hundred. Names are shared: every group is a record to check, never an
identification. Only the registers are asked, never the person.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any, ClassVar
from urllib.parse import urlencode

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.intel.names import similarity
from argus.modules.base import BaseModule
from argus.modules.corporate import person_name

FEC_API = "https://api.open.fec.gov/v1/schedules/schedule_a/"
FEC_PAGE = "https://www.fec.gov/data/receipts/individual-contributions/?"
EC_API = "https://search.electoralcommission.org.uk/api/search/Donations"
EC_PAGE = "https://search.electoralcommission.org.uk/English/Donations/{}"
MATCH = 0.92
MAX_GROUPS = 10
TITLES = re.compile(r"^(?:(?:mr|mrs|ms|miss|mx|dr|prof|sir|dame|lord|lady|the rt hon|rt hon|hon)\.?\s+)+", re.I)


def _amount(value: Any) -> float:
    """A donation's amount: a number, or text such as "£1,000.00"; 0 when unreadable."""
    try:
        return float(re.sub(r"[^\d.-]", "", str(value)) or 0) if not isinstance(value, (int, float)) else float(value)
    except ValueError:
        return 0.0


def _clean_name(raw: str) -> str:
    return TITLES.sub("", " ".join(str(raw or "").split())).strip()


def fec_groups(name: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """FEC contributions by this name, one group per donor as described (name, town, employer, occupation)."""
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for r in rows:
        donor = person_name(str(r.get("contributor_name") or ""))
        if not donor or similarity(name, donor, kind="person") < MATCH:
            continue
        town, state = str(r.get("contributor_city") or "").title(), str(r.get("contributor_state") or "")
        employer = str(r.get("contributor_employer") or "").strip()
        if employer.upper() in ("N/A", "NONE", "INFORMATION REQUESTED", "INFORMATION REQUESTED PER BEST EFFORTS"):
            employer = ""
        occupation = str(r.get("contributor_occupation") or "").strip()
        key = (donor.lower(), town.lower(), state, employer.lower(), occupation.lower())
        when = str(r.get("contribution_receipt_date") or "")[:10]
        g = groups.setdefault(key, {
            "register": "US political donations (FEC)", "name": donor, "town": town, "state": state,
            "zip": str(r.get("contributor_zip") or "")[:5], "employer": employer.title() if employer.isupper() else employer,
            "occupation": occupation.title() if occupation.isupper() else occupation, "count": 0, "total": 0.0,
            "first": when, "last": when, "recipients": [], "currency": "USD",
            "url": FEC_PAGE + urlencode({"contributor_name": str(r.get("contributor_name") or ""), "contributor_city": town,
                                         "contributor_state": state}),
        })  # fmt: skip
        g["count"] += 1
        g["total"] = round(g["total"] + _amount(r.get("contribution_receipt_amount")), 2)
        if when:
            g["first"] = min(g["first"] or when, when)
            g["last"] = max(g["last"], when)
        recipient = str((r.get("committee") or {}).get("name") or r.get("committee_name") or "").strip()
        if recipient and recipient not in g["recipients"]:
            g["recipients"].append(recipient)
    return list(groups.values())


def _ec_date(value: Any) -> str:
    m = re.search(r"-?\d+", str(value or ""))
    return datetime.fromtimestamp(int(m.group(0)) / 1000, tz=timezone.utc).date().isoformat() if m else ""


def ec_groups(name: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Electoral Commission donations from an individual of this name, one group per donor name."""
    groups: dict[str, dict[str, Any]] = {}
    for r in rows:
        if str(r.get("DonorStatus") or "") != "Individual":
            continue
        donor = _clean_name(str(r.get("DonorName") or ""))
        if not donor or similarity(name, donor, kind="person") < MATCH:
            continue
        when = _ec_date(r.get("AcceptedDate") or r.get("ReceivedDate"))
        g = groups.setdefault(donor.lower(), {
            "register": "UK political donations (Electoral Commission)", "name": donor, "count": 0, "total": 0.0,
            "first": when, "last": when, "recipients": [], "currency": "GBP", "references": [],
            "url": EC_PAGE.format(r.get("ECRef")) if r.get("ECRef") else None,
        })  # fmt: skip
        g["count"] += 1
        g["total"] = round(g["total"] + _amount(r.get("Value")), 2)
        if when:
            g["first"] = min(g["first"] or when, when)
            g["last"] = max(g["last"], when)
        recipient = str(r.get("RegulatedEntityName") or "").strip()
        if recipient and recipient not in g["recipients"]:
            g["recipients"].append(recipient)
        if r.get("ECRef") and len(g["references"]) < 20:
            g["references"].append(str(r["ECRef"]))
    return list(groups.values())


def as_record(g: dict[str, Any]) -> dict[str, Any]:
    """A group as a record for the person's register record: what it says, where, when."""
    amount = f"{'$' if g['currency'] == 'USD' else '£'}{g['total']:,.0f}"
    who = ", ".join(x for x in (g.get("occupation"), g.get("employer")) if x)
    about = (f"{g['count']} donation{'s' if g['count'] != 1 else ''} ({amount}) to "
             f"{', '.join(g['recipients'][:3]) or 'a party or candidate'}") + (f"; {who}" if who else "")  # fmt: skip
    span = g["first"][:4] if g["first"][:4] == g["last"][:4] else f"{g['first'][:4]}-{g['last'][:4]}"
    return {k: v for k, v in {
        "register": g["register"], "name": g["name"], "about": about, "date": g["last"], "span": span,
        "town": g.get("town"), "state": g.get("state"), "employer": g.get("employer"),
        "occupation": g.get("occupation"), "url": g.get("url"), "count": g["count"], "total": g["total"],
        "currency": g["currency"], "recipients": g["recipients"][:10],
    }.items() if v not in (None, "", [])}  # fmt: skip


class PoliticalDonationsModule(BaseModule):
    name = "political_donations"
    description = ("Political donations by name: the US FEC (employer, occupation, town; free key) and the UK "
                   "Electoral Commission (free)")  # fmt: skip
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True
    attack_techniques = ("T1589.003", "T1591.004")
    rate_limits: ClassVar[dict[str, float]] = {"api.open.fec.gov": 1.0, "search.electoralcommission.org.uk": 1.0}

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and len(entity.value.split()) >= 2

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        name = " ".join(entity.value.split())
        groups: list[dict[str, Any]] = []
        key = self.secret("fec_api_key")  # sent in the query string: registered so errors never show it
        if key:
            params = {"contributor_name": name, "per_page": "100", "sort": "-contribution_receipt_date",
                      "is_individual": "true", "api_key": key}  # fmt: skip
            groups += await self._ask(session, "FEC", FEC_API, params, "results", fec_groups, name)
        params = {"query": name, "rows": "100", "start": "0", "sort": "AcceptedDate", "order": "desc"}
        groups += await self._ask(session, "Electoral Commission", EC_API, params, "Result", ec_groups, name)
        if not groups:
            return
        city = str((config.hints or {}).get("city") or "").lower()
        groups.sort(key=lambda g: (bool(city) and city in str(g.get("town") or "").lower(), g["last"]), reverse=True)
        entity.metadata["donations"] = [as_record(g) for g in groups[:MAX_GROUPS]]
        return
        yield  # pragma: no cover - this module only adds records to the person

    async def _ask(self, session: HttpClient, source: str, url: str, params: dict[str, str], field: str,
                   group: Any, name: str) -> list[dict[str, Any]]:  # fmt: skip
        """One register's groups; a register that refuses or fails is reported and the other still asked."""
        try:
            async with session.get(url, params=params) as resp:
                if resp.status != 200:
                    self.report_error(source, f"HTTP {resp.status}")
                    return []
                body = await resp.json(content_type=None)
            rows = body.get(field) if isinstance(body, dict) else None
            return list(group(name, [r for r in rows or [] if isinstance(r, dict)]))
        except Exception as exc:  # one register failing never loses the other's records
            self.report_error(source, exc)
            return []
