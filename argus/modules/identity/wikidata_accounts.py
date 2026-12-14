"""Official accounts listed on Wikidata, and the Wikidata entry that lists a known account.

Wikidata, the structured database behind Wikipedia, keeps for many public figures (politicians, executives,
journalists, academics, artists, athletes) the identifiers of their official accounts: X, Instagram, Facebook,
TikTok, YouTube, LinkedIn, GitHub, Mastodon, Bluesky, Google Scholar, ORCID, IMDb, and their website. Editors
cite sources for them, and the list is curated.

* **From a known account** (a profile link): Wikidata is asked which entry lists that exact account
  (``haswbstatement``). The entry's other accounts belong to the same person as the known account, so they are
  graded *strong*.
* **From a username**: the same question for the handle on X, Instagram, GitHub and TikTok. A handle can be
  shared, so these are *probable*.
* **From a name**: :mod:`argus.modules.identity.public_records` already finds entries by name; it now keeps the
  accounts they list (with :func:`accounts_from_claims`) as links to review.

Only people's entries (instance of human, Q5) are used. Only Wikidata is asked.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule

API = "https://www.wikidata.org/w/api.php"
ITEM = "https://www.wikidata.org/wiki/{}"
# property -> (platform, URL template, hosts of that platform)
ACCOUNTS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "P2002": ("X", "https://x.com/{}", ("x.com", "twitter.com")),
    "P2003": ("Instagram", "https://www.instagram.com/{}", ("instagram.com",)),
    "P2013": ("Facebook", "https://www.facebook.com/{}", ("facebook.com",)),
    "P7085": ("TikTok", "https://www.tiktok.com/@{}", ("tiktok.com",)),
    "P2397": ("YouTube", "https://www.youtube.com/channel/{}", ("youtube.com",)),
    "P6634": ("LinkedIn", "https://www.linkedin.com/in/{}", ("linkedin.com",)),
    "P2037": ("GitHub", "https://github.com/{}", ("github.com",)),
    "P12361": ("Bluesky", "https://bsky.app/profile/{}", ("bsky.app",)),
    "P1960": ("Google Scholar", "https://scholar.google.com/citations?user={}", ()),
    "P496": ("ORCID", "https://orcid.org/{}", ("orcid.org",)),
    "P345": ("IMDb", "https://www.imdb.com/name/{}", ()),
}
MASTODON = "P4033"  # user@server
WEBSITE = "P856"
BY_USERNAME = ("P2002", "P2003", "P2037", "P7085")  # handles common enough to look up on their own
MAX_ITEMS = 3


def _values(claims: dict[str, Any], prop: str) -> list[str]:
    out = []
    for c in claims.get(prop) or []:
        if (c.get("rank") or "normal") == "deprecated":
            continue  # an old account the editors marked as no longer theirs
        value = ((c.get("mainsnak") or {}).get("datavalue") or {}).get("value")
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
    return out


def is_human(claims: dict[str, Any]) -> bool:
    return any(((c.get("mainsnak") or {}).get("datavalue") or {}).get("value", {}).get("id") == "Q5"
               for c in claims.get("P31") or [])  # fmt: skip


def accounts_from_claims(claims: dict[str, Any]) -> list[dict[str, str]]:
    """The accounts and website an entry lists: ``{platform, url, value, property}``."""
    out = [
        {"platform": platform, "url": template.format(quote(value, safe="@.-_")), "value": value, "property": prop}
        for prop, (platform, template, _hosts) in ACCOUNTS.items()
        for value in _values(claims, prop)[:3]
    ]
    for value in _values(claims, MASTODON)[:3]:
        user, _, server = value.lstrip("@").partition("@")
        if user and "." in server:
            out.append({"platform": "Mastodon", "url": f"https://{server}/@{user}", "value": value,
                        "property": MASTODON})  # fmt: skip
    out += [
        {"platform": "Website", "url": value, "value": value, "property": WEBSITE}
        for value in _values(claims, WEBSITE)[:3]
        if value.startswith(("http://", "https://"))
    ]
    return out


def property_for(url: str) -> tuple[str, str] | None:
    """(property, identifier) a profile link can be looked up by, when Wikidata keeps that platform."""
    parts = urlsplit(url if "//" in url else f"https://{url}")
    host = (parts.hostname or "").lower().removeprefix("www.").removeprefix("m.")
    segments = [s for s in parts.path.split("/") if s]
    if not segments:
        return None
    for prop, (_platform, _template, hosts) in ACCOUNTS.items():
        if host not in hosts:
            continue
        if prop == "P2397":
            ident = segments[1] if segments[0] == "channel" and len(segments) > 1 else ""
        elif prop == "P6634":
            ident = segments[1] if segments[0] == "in" and len(segments) > 1 else ""
        elif prop == "P12361":
            ident = segments[1] if segments[0] == "profile" and len(segments) > 1 else ""
        elif prop == "P496":
            ident = segments[0]
        else:
            ident = segments[0].lstrip("@")
        if ident and re.fullmatch(r"[A-Za-z0-9._@:-]{2,100}", ident):
            return prop, ident
    return None


class WikidataAccountsModule(BaseModule):
    name = "wikidata_accounts"
    description = "Wikidata: the public figure's entry that lists a known account, and every other account it lists"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.USERNAME, EntityType.SOCIAL_PROFILE]
    third_party_safe = True
    attack_techniques = ("T1593.001",)
    rate_limits: ClassVar[dict[str, float]] = {"www.wikidata.org": 1.0}

    def can_handle(self, entity: Entity) -> bool:
        if entity.depth > 1:
            return False
        if entity.type == EntityType.SOCIAL_PROFILE:
            return property_for(entity.value) is not None
        return entity.type == EntityType.USERNAME and bool(re.fullmatch(r"@?[A-Za-z0-9._-]{3,40}", entity.value))

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        if entity.type == EntityType.SOCIAL_PROFILE:
            found = property_for(entity.value)
            lookups = [found] if found else []
            from_account = True
        else:
            handle = entity.value.strip().lstrip("@")
            lookups = [(prop, handle) for prop in BY_USERNAME]
            from_account = False
        ids: list[str] = []
        for prop, ident in lookups:
            for value in dict.fromkeys((ident, ident.lower())):
                params = {"action": "query", "list": "search", "srsearch": f"haswbstatement:{prop}={value}",
                          "srlimit": str(MAX_ITEMS), "format": "json"}  # fmt: skip
                try:
                    async with session.get(API, params=params) as resp:
                        if resp.status != 200:
                            self.report_error("Wikidata", f"HTTP {resp.status}")
                            continue
                        hits = ((await resp.json(content_type=None)).get("query") or {}).get("search") or []
                except Exception as exc:  # one lookup failing never stops the others
                    self.report_error("Wikidata", exc)
                    continue
                ids += [str(h.get("title")) for h in hits if isinstance(h, dict)
                        and re.fullmatch(r"Q\d+", str(h.get("title") or ""))]  # fmt: skip
                if hits:
                    break
        ids = list(dict.fromkeys(ids))[:MAX_ITEMS]
        if not ids:
            return
        params = {"action": "wbgetentities", "ids": "|".join(ids), "props": "claims|labels|descriptions",
                  "languages": "en", "format": "json"}  # fmt: skip
        async with session.get(API, params=params) as resp:
            if resp.status != 200:
                return
            items = (await resp.json(content_type=None)).get("entities") or {}
        confidence = 0.85 if from_account else 0.6
        how = "listed on the same Wikidata entry as the known account" if from_account else \
            "listed on a Wikidata entry with this username"  # fmt: skip
        depth = entity.depth + 1
        start = entity.value.rstrip("/").lower()
        for qid in ids:
            item = items.get(qid) or {}
            claims = item.get("claims") or {}
            if not is_human(claims):
                continue
            label = str(((item.get("labels") or {}).get("en") or {}).get("value") or qid)
            accounts = accounts_from_claims(claims)
            wiki = Entity.create(
                EntityType.SOCIAL_PROFILE, ITEM.format(qid), label=f"Wikidata: {label}", source_module=self.name,
                confidence=confidence, depth=depth,
                metadata={"platform": "Wikidata", "origin": how, "wikidata": qid,
                          "profile": {"display_name": label,
                                      "bio": str(((item.get("descriptions") or {}).get("en") or {}).get("value") or ""),
                                      "links": [a["url"] for a in accounts]}},
            )  # fmt: skip
            yield wiki
            yield Relation.create(entity.id, wiki.id, RelationType.HAS_ACCOUNT, confidence=confidence,
                                  label="Wikidata entry listing this account")  # fmt: skip
            for acc in accounts:
                if acc["url"].rstrip("/").lower() == start or acc["platform"] == "Website":
                    continue
                profile = Entity.create(
                    EntityType.SOCIAL_PROFILE, acc["url"], label=f"{acc['platform']}: {acc['value']}",
                    source_module=self.name, confidence=confidence, depth=depth,
                    metadata={"platform": acc["platform"], "origin": how, "wikidata": qid,
                              "wikidata_property": acc["property"]},
                )  # fmt: skip
                yield profile
                yield Relation.create(wiki.id, profile.id, RelationType.HAS_ACCOUNT, confidence=confidence,
                                      label=f"Listed on Wikidata ({acc['platform']})")  # fmt: skip
