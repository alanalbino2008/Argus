"""News about a person: press articles that name them, from Brave News and Google News.

A web search ranks news articles low against profiles and directories, and old local news (an award, a
court report, a charity run, a quote in a story about their employer) rarely reaches its first page. A
news search looks only at news: this module asks Brave News and Google News (through Serper, or SerpApi
without it) for the person's exact name, and for the name with the known town and the known employer.

Every article is checked before it is kept: the name must really appear in its title or summary. An
article that also names the known town or employer comes first, and scores higher as a candidate. It
becomes a page candidate ("news") with the publication and date, for the investigator to confirm or
reject: two people can share a name. Only the search engines are asked, never the publications.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.modules.base import BaseModule
from argus.modules.identity.person_dorks import _clean
from argus.modules.identity.web_mentions import mention_entities, name_pattern, social_profile

MAX_KEPT = 20


def news_plan(name: str, hints: dict[str, Any]) -> list[str]:
    """The news searches for a name: on its own, then with the known town and the known employer."""
    quoted = f'"{name}"'
    plan = [quoted]
    for detail in (hints.get("city"), hints.get("employer")):
        value = _clean(detail)
        if len(value) >= 3:
            plan.append(f'{quoted} "{value}"')
    return plan


class NewsMentionsModule(BaseModule):
    name = "news_mentions"
    description = "News articles that name a person (Brave News and Google News), checked for the name"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True  # asks the search engines only
    timeout_factor = 2.0
    attack_techniques = ("T1593.001",)

    @classmethod
    def is_configured(cls) -> bool:
        return available("web_search")

    def can_handle(self, entity: Entity) -> bool:
        return super().can_handle(entity) and entity.depth == 0

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        name = " ".join(entity.value.replace('"', " ").split())
        if len(name.split()) < 2 or len(name) > 80:
            return  # a single word finds everyone
        hints = config.hints or {}
        pattern = name_pattern(name)
        context = [c.lower() for c in (_clean(hints.get("city")), _clean(hints.get("employer"))) if len(c) >= 3]
        kept: dict[str, dict[str, Any]] = {}
        searched = []
        for query in news_plan(name, hints):
            try:
                answer = await lookup(session, "web_search", "news", {"q": query})
            except ConnectError as exc:
                self.report_error("news search", exc.detail)
                if exc.status in (402, 502):
                    break
                continue
            results = (answer.get("web") or {}).get("results") or []
            searched.append({"query": query, "results": len(results), "engines": answer.get("engines") or {}})
            for r in results:
                url = str(r.get("url") or "")
                title = str(r.get("title") or "")[:200]
                snippet = re.sub(r"<[^>]+>", "", str(r.get("description") or ""))[:400]
                text = f"{title} {snippet}"
                if not url.startswith(("https://", "http://")) or not pattern.search(text):
                    continue  # the name isn't in it: not about them
                matched = [c for c in context if c in text.lower()]
                if url in kept:
                    kept[url]["matched"] = list(dict.fromkeys([*kept[url]["matched"], *matched]))
                    continue
                publication = str(r.get("source") or "")[:120]
                kept[url] = {"url": url, "title": title, "kind": "news", "age": r.get("age"), "query": query,
                             "snippet": f"{publication}: {snippet}" if publication else snippet,
                             "matched": matched, "engines": r.get("engines") or []}  # fmt: skip
        entity.metadata["news"] = {"searches": searched, "kept": len(kept)}
        ranked = sorted(kept.values(), key=lambda m: (-len(m["matched"]), -len(m["engines"])))
        for mention in ranked[:MAX_KEPT]:
            if social_profile(mention["url"]):
                continue  # news only: a profile is not an article
            for item in mention_entities(self.name, entity, mention):
                yield item
