"""Have I Been Pwned: data breaches and pastes containing an email address (requires ARGUS_HIBP_API_KEY).

Breach exposure is strong evidence for credential-stuffing and phishing risk
(ATT&CK T1589.001). Only breach *metadata* is collected - never credentials.

In a person search, each breach is also a fact about the person: the address had an account on that
service, and was in use by the breach date. **Pastes** (dumps posted on Pastebin and similar sites that
included the address) are returned as pages: such a dump often lists the address beside a username, a name
or other addresses, and is usually deleted soon after, so the archived copy is read (``page_archive``)
and what it names becomes candidates in turn. HIBP itself never gives the usernames in a breach.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import ClassVar
from urllib.parse import quote

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule

API = "https://haveibeenpwned.com/api/v3"
MAX_BREACHES = 25
MAX_PASTES = 10
PASTE_URLS = {"pastebin": "https://pastebin.com/{}", "pastie": "https://pastie.org/pastes/{}",
              "slexy": "https://slexy.org/view/{}", "ghostbin": "https://ghostbin.com/paste/{}",
              "justpaste": "https://justpaste.it/{}"}  # fmt: skip


def paste_url(paste: dict) -> str | None:
    """Where a paste HIBP lists was posted (None for opted-out or unknown sources)."""
    source, ident = str(paste.get("Source") or "").lower(), str(paste.get("Id") or "")
    if source == "adhocurl":
        return ident if ident.startswith(("https://", "http://")) else None
    if not ident or "/" in ident or source not in PASTE_URLS:
        return None
    return PASTE_URLS[source].format(quote(ident, safe=""))


class HibpModule(BaseModule):
    name = "hibp"
    description = "Have I Been Pwned: public data breaches that included an email address"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.EMAIL]
    attack_techniques = ("T1589.001",)
    requires_settings = ("hibp_api_key",)
    rate_limits: ClassVar[dict[str, float]] = {"haveibeenpwned.com": 6.5}  # entry-level plan: 10 requests/minute

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        email = entity.value.strip().lower()
        headers = {"hibp-api-key": self.secret("hibp_api_key")}
        url = f"{API}/breachedaccount/{quote(email, safe='')}?truncateResponse=false"
        breaches: list = []
        async with session.get(url, headers=headers) as resp:
            if resp.status == 404:
                entity.metadata["breach_count"] = 0  # HIBP's documented "not pwned" answer
            elif resp.status != 200:
                self.report_error("hibp", f"HTTP {resp.status}")
                return  # key refused or rate-limited: the paste search would fail too
            else:
                breaches = await resp.json()

        entity.metadata["breach_count"] = len(breaches)
        entity.metadata["breached_services"] = sorted({str(b.get("Domain")) for b in breaches if b.get("Domain")})[:50]
        for breach in sorted(breaches, key=lambda b: b.get("BreachDate", ""), reverse=True)[:MAX_BREACHES]:
            name = breach.get("Name") or breach.get("Title")
            if not name:
                continue
            breach_entity = Entity.create(
                entity_type=EntityType.BREACH,
                value=name,
                label=f"Breach: {breach.get('Title', name)} ({breach.get('BreachDate', '?')[:4]})",
                metadata={
                    "breach_date": breach.get("BreachDate"),
                    "domain": breach.get("Domain"),
                    "pwn_count": breach.get("PwnCount"),
                    "data_classes": breach.get("DataClasses", []),
                    "is_verified": breach.get("IsVerified"),
                    "is_sensitive": breach.get("IsSensitive"),
                },
                source_module=self.name,
                confidence=0.99 if breach.get("IsVerified") else 0.7,
                depth=entity.depth + 1,
            )
            yield breach_entity
            yield Relation.create(
                source_id=entity.id,
                target_id=breach_entity.id,
                rel_type=RelationType.EXPOSES,
                label="Exposed in breach",
            )
        async for item in self._pastes(entity, session, headers):
            yield item

    async def _pastes(self, entity: Entity, session: HttpClient, headers: dict) -> AsyncIterator[Entity | Relation]:
        """Pastes that included the address, as pages to read (their archived copies)."""
        url = f"{API}/pasteaccount/{quote(entity.value.strip().lower(), safe='')}"
        async with session.get(url, headers=headers) as resp:
            if resp.status != 200:
                if resp.status != 404:  # 404: in no paste
                    self.report_error("hibp pastes", f"HTTP {resp.status}")
                return
            pastes = await resp.json()
        pastes = [p for p in pastes or [] if isinstance(p, dict)]
        entity.metadata["paste_count"] = len(pastes)
        for paste in sorted(pastes, key=lambda p: str(p.get("Date") or ""), reverse=True)[:MAX_PASTES]:
            address = paste_url(paste)
            if address is None:
                continue
            when = str(paste.get("Date") or "")[:10] or None
            page = Entity.create(
                EntityType.URL, address, label=f"Paste: {paste.get('Title') or address}"[:200],
                source_module=self.name, confidence=0.7, depth=entity.depth + 1,
                metadata={"category": "mention", "mention_kind": "paste site", "out_of_scope": True,
                          "page_age": when, "origin": "a paste that included the address (Have I Been Pwned)",
                          "snippet": f"Paste on {paste.get('Source')} ({when or 'date unknown'}) listing "
                                     f"{paste.get('EmailCount') or 'several'} email addresses, including {entity.value}"},
            )  # fmt: skip
            yield page
            yield Relation.create(entity.id, page.id, RelationType.EXPOSES, label="Listed in a paste")
