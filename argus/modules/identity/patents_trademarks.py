"""Patents and trademarks in a person's name.

A patent names each **inventor** with the town they lived in when it was filed, and the company it was
**assigned** to (usually their employer). That gives a dated, official record of where someone lived, who they
worked for and who they worked with. A trademark names its **owner**, sometimes a person.

* **US patents, PatentsView** (``ARGUS_PATENTSVIEW_API_KEY``, free from the USPTO): granted US patents by
  inventor name, with the inventor's city, state and country, the assignee and the date.
* **Patents worldwide, The Lens** (``ARGUS_LENS_API_KEY``; free for non-commercial use, otherwise a
  subscription): patent documents from about 100 offices by inventor name, with the inventor's country of
  residence and the applicant.
* **Patents and trademarks through the web search engines** (when web search is set up): Google Patents and
  the public trademark-register mirrors, searched for the exact name. No register offers a free search of
  trademarks by owner name.

Patents are grouped by the inventor as each one describes them (town and assignee), so a prolific inventor is a
few records, not hundreds. Names are shared: every group is a record to check, never an identification.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import urlencode, urlsplit

from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.core.settings import get_settings
from argus.intel.names import similarity
from argus.modules.base import BaseModule
from argus.modules.corporate import company_name, person_name
from argus.modules.identity.person_dorks import any_site
from argus.modules.identity.web_mentions import mention_entities, name_pattern

PATENTSVIEW = "https://search.patentsview.org/api/v1/patent/"
LENS = "https://api.lens.org/patent/search"
GOOGLE_PATENTS = "https://patents.google.com/?"
MATCH = 0.92
MAX_GROUPS = 10
MAX_WEB = 8
SITES = ("patents.google.com", "trademarkia.com", "uspto.report", "trademarks.justia.com")
SITE_NAMES = {"patents.google.com": "Google Patents", "trademarkia.com": "Trademark register (Trademarkia)",
              "uspto.report": "US trademark register (USPTO.report)",
              "trademarks.justia.com": "US trademark register (Justia)"}  # fmt: skip


def _group(groups: dict[tuple[str, ...], dict[str, Any]], *, register: str, name: str, town: str, state: str,
           country: str, assignee: str, number: str, title: str, date: str, coinventors: list[str]) -> None:  # fmt: skip
    key = (register, town.lower(), state.lower(), country.lower(), assignee.lower())
    g = groups.setdefault(key, {
        "register": register, "name": name, "town": town, "state": state, "country": country,
        "employer": assignee, "count": 0, "first": date, "last": date, "titles": [], "numbers": [],
        "coinventors": [],
        "url": GOOGLE_PATENTS + urlencode({k: v for k, v in (("inventor", name), ("assignee", assignee)) if v}),
    })  # fmt: skip
    g["count"] += 1
    if date:
        g["first"] = min(g["first"] or date, date)
        g["last"] = max(g["last"], date)
    if title and len(g["titles"]) < 5:
        g["titles"].append(title)
    if number and len(g["numbers"]) < 20:
        g["numbers"].append(number)
    for c in coinventors:
        if c not in g["coinventors"] and len(g["coinventors"]) < 15:
            g["coinventors"].append(c)


def _full(i: dict[str, Any]) -> str:
    return " ".join(x for x in (str(i.get("inventor_name_first") or ""), str(i.get("inventor_name_last") or "")) if x)


def patentsview_groups(name: str, patents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """US patents with an inventor of this name, one group per town and assignee."""
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for p in patents:
        inventors = p.get("inventors") or []
        mine = next((i for i in inventors if similarity(name, _full(i), kind="person") >= MATCH), None)
        if mine is None:
            continue
        assignees = p.get("assignees") or []
        assignee = next((str(a.get("assignee_organization")) for a in assignees if a.get("assignee_organization")), "")
        _group(groups, register="US patents (USPTO, PatentsView)", name=person_name(_full(mine)),
               town=str(mine.get("inventor_city") or ""), state=str(mine.get("inventor_state") or ""),
               country=str(mine.get("inventor_country") or ""), assignee=company_name(assignee) if assignee else "",
               number=f"US{p.get('patent_id')}" if p.get("patent_id") else "", title=str(p.get("patent_title") or ""),
               date=str(p.get("patent_date") or "")[:10],
               coinventors=[person_name(_full(i)) for i in inventors if i is not mine and _full(i)])  # fmt: skip
    return list(groups.values())


def _lens_name(party: dict[str, Any]) -> str:
    return " ".join(str((party.get("extracted_name") or {}).get("value") or "").split())


def lens_groups(name: str, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Patent documents worldwide with an inventor of this name, one group per country and applicant."""
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for d in docs:
        parties = (d.get("biblio") or {}).get("parties") or {}
        inventors = parties.get("inventors") or []

        def norm(raw: str) -> str:  # offices write "MUSK ELON" or "Musk, Elon"
            return person_name(raw) if "," in raw else raw.title() if raw.isupper() else raw

        mine = next((i for i in inventors if max(similarity(name, norm(_lens_name(i)), kind="person"),
                                                  similarity(name, " ".join(reversed(_lens_name(i).split())), kind="person"))
                     >= MATCH), None)  # fmt: skip
        if mine is None:
            continue
        applicant = next((_lens_name(a) for a in parties.get("applicants") or [] if _lens_name(a)), "")
        titles = (d.get("biblio") or {}).get("invention_title") or []
        title = next((str(t.get("text")) for t in titles if t.get("lang") == "en"), "") or (
            str(titles[0].get("text")) if titles else ""
        )
        number = f"{d.get('jurisdiction') or ''}{d.get('doc_number') or ''}{d.get('kind') or ''}"
        _group(groups, register="Patents worldwide (The Lens)", name=norm(_lens_name(mine)), town="", state="",
               country=str(mine.get("residence") or ""), assignee=company_name(applicant) if applicant else "",
               number=number, title=title, date=str(d.get("date_published") or "")[:10],
               coinventors=[norm(_lens_name(i)) for i in inventors if i is not mine and _lens_name(i)])  # fmt: skip
    return list(groups.values())


def as_record(g: dict[str, Any]) -> dict[str, Any]:
    """A group as a record on the person: what, where, for whom, when."""
    span = g["first"][:4] if g["first"][:4] == g["last"][:4] else f"{g['first'][:4]}-{g['last'][:4]}"
    where = ", ".join(x for x in (g.get("town"), g.get("state"), g.get("country")) if x)
    about = (f"{g['count']} patent{'s' if g['count'] != 1 else ''}" + (f" assigned to {g['employer']}" if g["employer"]
             else "") + (f"; inventor in {where}" if where else "") + (f": {'; '.join(g['titles'][:3])}"
             if g["titles"] else ""))  # fmt: skip
    return {k: v for k, v in {
        "register": g["register"], "name": g["name"], "about": about[:600], "date": g["last"], "span": span,
        "town": g.get("town"), "state": g.get("state") or g.get("country"), "employer": g.get("employer"),
        "url": g.get("url"), "count": g["count"], "numbers": g["numbers"], "coinventors": g["coinventors"],
    }.items() if v not in (None, "", [])}  # fmt: skip


class PatentsTrademarksModule(BaseModule):
    name = "patents_trademarks"
    description = ("Patents and trademarks in a person's name: US patents (PatentsView key), patents worldwide "
                   "(The Lens key), and Google Patents and trademark registers through web search")  # fmt: skip
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True
    attack_techniques = ("T1589.003", "T1591.004")
    rate_limits: ClassVar[dict[str, float]] = {"search.patentsview.org": 1.5, "api.lens.org": 1.0}

    @classmethod
    def is_configured(cls) -> bool:
        s = get_settings()
        return bool(s.patentsview_api_key or s.lens_api_key) or available("web_search")

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and 2 <= len(entity.value.split()) <= 6

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        name = " ".join(entity.value.replace('"', " ").split())
        groups: list[dict[str, Any]] = []
        for source, setting, reader in (("PatentsView", "patentsview_api_key", self._patentsview),
                                        ("The Lens", "lens_api_key", self._lens)):  # fmt: skip
            key = self.secret(setting)  # registered so a recorded error never shows it
            if not key:
                continue
            try:
                groups += await reader(session, name, key)
            except Exception as exc:  # one register failing never loses the others' records
                self.report_error(source, exc)
        if groups:
            city = str((config.hints or {}).get("city") or "").lower()
            groups.sort(key=lambda g: (bool(city) and city == str(g.get("town") or "").lower(), g["last"]),
                        reverse=True)  # fmt: skip
            entity.metadata["patents"] = [as_record(g) for g in groups[:MAX_GROUPS]]
        if available("web_search"):
            try:
                found = await self._web(session, name, entity)
            except Exception as exc:
                self.report_error("web_search", exc)
                found = []
            for item in found:
                yield item

    async def _patentsview(self, session: HttpClient, name: str, key: str) -> list[dict[str, Any]]:
        words = name.split()
        params = {
            "q": json.dumps({"_and": [{"inventors.inventor_name_first": words[0]},
                                      {"inventors.inventor_name_last": words[-1]}]}),
            "f": json.dumps(["patent_id", "patent_title", "patent_date", "inventors.inventor_name_first",
                             "inventors.inventor_name_last", "inventors.inventor_city", "inventors.inventor_state",
                             "inventors.inventor_country", "assignees.assignee_organization"]),
            "o": json.dumps({"size": 100}), "s": json.dumps([{"patent_date": "desc"}]),
        }  # fmt: skip
        async with session.get(PATENTSVIEW, params=params, headers={"X-Api-Key": key}) as resp:
            if resp.status != 200:
                self.report_error("PatentsView", f"HTTP {resp.status}")
                return []
            return patentsview_groups(name, (await resp.json(content_type=None)).get("patents") or [])

    async def _lens(self, session: HttpClient, name: str, key: str) -> list[dict[str, Any]]:
        body = {"query": {"match_phrase": {"inventor.name": name}}, "size": 100,
                "sort": [{"date_published": "desc"}],
                "include": ["lens_id", "jurisdiction", "doc_number", "kind", "date_published",
                            "biblio.invention_title", "biblio.parties.inventors", "biblio.parties.applicants"]}  # fmt: skip
        async with session.post(LENS, json=body, headers={"Authorization": f"Bearer {key}"}) as resp:
            if resp.status != 200:
                self.report_error("The Lens", f"HTTP {resp.status}")
                return []
            return lens_groups(name, (await resp.json(content_type=None)).get("data") or [])

    async def _web(self, session: HttpClient, name: str, entity: Entity) -> list[Entity | Relation]:
        query = any_site(f'"{name}"', SITES)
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
            register = next((v for k, v in SITE_NAMES.items() if host == k or host.endswith("." + k)), "")
            if not register or not pattern.search(f"{title} {snippet}"):
                continue
            kind = "patent" if "patent" in host else "trademark"
            mention = {"url": url, "title": title, "snippet": f"{register}: {snippet}", "kind": kind,
                       "age": r.get("age"), "query": query, "engines": r.get("engines") or []}  # fmt: skip
            out += mention_entities(self.name, entity, mention)
            kept += 1
            if kept >= MAX_WEB:
                break
        return out
