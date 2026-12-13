"""Accounts that prove they belong together.

* **Keybase, looked up backwards.** Keybase users prove they control other accounts (GitHub, X, Reddit, Hacker
  News, a website) by posting a signed statement on each. Keybase answers "which Keybase user proved *this*
  account?", so from one known account Argus finds the Keybase user and every other account they proved, with
  the fingerprint of their PGP key. From a known profile link or website the proofs are verified (they are
  cryptographic); from a bare username they are only as good as the guess that the username is theirs on that
  platform, and are graded so.
* **Bluesky domain handles.** A Bluesky handle can be a domain (jane.example), which Bluesky only allows after
  checking the domain's DNS or a file on its website. A known website that is someone's Bluesky handle proves
  the Bluesky account is the website owner's.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule

KEYBASE = (
    "https://keybase.io/_/api/1.0/user/lookup.json?{field}={value}&fields=basics,profile,proofs_summary,public_keys"
)
PROOF_URLS = {"github": "https://github.com/{}", "twitter": "https://x.com/{}", "reddit": "https://www.reddit.com/user/{}",
              "hackernews": "https://news.ycombinator.com/user?id={}", "mastodon": "https://{}",
              "facebook": "https://www.facebook.com/{}"}  # fmt: skip
PLATFORM_NAMES = {"github": "GitHub", "twitter": "X (Twitter)", "reddit": "Reddit", "hackernews": "Hacker News",
                  "mastodon": "Mastodon", "facebook": "Facebook"}  # fmt: skip
HOST_FIELD = {"github.com": "github", "twitter.com": "twitter", "x.com": "twitter", "reddit.com": "reddit",
              "news.ycombinator.com": "hackernews"}  # fmt: skip
GUESS_FIELDS = ("github", "twitter", "reddit", "hackernews")  # a bare username is tried as each
MAX_PROOFS = 12


def keybase_user(data: Any) -> dict[str, Any] | None:
    """The Keybase user in a lookup answer, with their proofs and key fingerprint."""
    them = [t for t in (data or {}).get("them") or [] if t]
    if not them:
        return None
    user = them[0]
    name = ((user.get("basics") or {}).get("username")) or ""
    if not name:
        return None
    profile = user.get("profile") or {}
    proofs = []
    for p in (user.get("proofs_summary") or {}).get("all") or []:
        kind, tag = str(p.get("proof_type") or ""), str(p.get("nametag") or "")
        if not tag:
            continue
        if kind in ("dns", "generic_web_site"):
            proofs.append({"platform": "Website", "url": str(p.get("service_url") or f"https://{tag}"), "handle": tag})
        elif kind in PROOF_URLS:
            proofs.append({"platform": PLATFORM_NAMES[kind], "url": PROOF_URLS[kind].format(tag), "handle": tag})
    fingerprint = str(((user.get("public_keys") or {}).get("primary") or {}).get("key_fingerprint") or "")
    return {"username": name, "full_name": profile.get("full_name") or "", "location": profile.get("location") or "",
            "bio": profile.get("bio") or "", "proofs": proofs[:MAX_PROOFS], "fingerprint": fingerprint.upper()}  # fmt: skip


class OwnershipProofsModule(BaseModule):
    name = "ownership_proofs"
    description = "Accounts proven to belong together: Keybase proofs looked up from a known account, and websites used as Bluesky handles"
    supported_entity_types: ClassVar[list[EntityType]] = [
        EntityType.USERNAME,
        EntityType.SOCIAL_PROFILE,
        EntityType.DOMAIN,
    ]
    third_party_safe = True
    attack_techniques = ("T1593", "T1589.003")
    rate_limits: ClassVar[dict[str, float]] = {"keybase.io": 0.5, "public.api.bsky.app": 0.3}

    def can_handle(self, entity: Entity) -> bool:
        return super().can_handle(entity) and entity.depth <= 1

    async def _keybase(self, session: HttpClient, field: str, value: str) -> dict[str, Any] | None:
        async with session.get(KEYBASE.format(field=field, value=quote(value))) as resp:
            if resp.status != 200:
                return None
            return keybase_user(await resp.json())

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        depth = entity.depth + 1
        lookups: list[tuple[str, str, bool]] = []  # (keybase field, value, verified)
        if entity.type == EntityType.USERNAME:
            handle = entity.value.strip().lstrip("@")
            lookups = [(f, handle, False) for f in GUESS_FIELDS]
        elif entity.type == EntityType.SOCIAL_PROFILE:
            parts = urlsplit(entity.value if "//" in entity.value else f"https://{entity.value}")
            host = (parts.hostname or "").lower().removeprefix("www.")
            segments = [s for s in parts.path.split("/") if s]
            field = HOST_FIELD.get(host)
            handle = (parts.query.split("id=", 1)[-1] if field == "hackernews" and "id=" in parts.query
                      else segments[1] if field == "reddit" and len(segments) > 1 and segments[0] in ("user", "u")
                      else segments[0] if segments else "")  # fmt: skip
            if field and handle:
                lookups = [(field, handle.lstrip("@"), True)]
        elif entity.type == EntityType.DOMAIN:
            domain = entity.value.strip().lower().removeprefix("www.")
            lookups = [("domain", domain, True)]
            async for item in self._bluesky(session, entity, domain, depth):
                yield item

        seen: set[str] = set()
        for field, value, verified in lookups:
            user = await self._keybase(session, field, value)
            if user is None or user["username"] in seen:
                continue
            seen.add(user["username"])
            where = PLATFORM_NAMES.get(field, "the website" if field == "domain" else field)
            why = (f"proved on Keybase: the Keybase user signed a statement on {where} {value}" if verified
                   else f"a Keybase user proved the account {value} on {where}: theirs only if that account is")  # fmt: skip
            md: dict[str, Any] = {"platform": "Keybase", "origin": "verified by Keybase proof" if verified else "Keybase proof of the same handle",
                                  "proof_of": f"{where}: {value}", "pgp_fingerprint": user["fingerprint"],
                                  "profile": {k: v for k, v in {"display_name": user["full_name"], "location": user["location"],
                                                                 "bio": user["bio"], "links": [p["url"] for p in user["proofs"]]}.items() if v}}  # fmt: skip
            if verified:
                md["verified"] = True
            kb = Entity.create(EntityType.SOCIAL_PROFILE, f"https://keybase.io/{user['username']}",
                               label=f"Keybase: {user['full_name'] or user['username']}", source_module=self.name,
                               confidence=0.95 if verified else 0.75, depth=depth, metadata=md)  # fmt: skip
            yield kb
            yield Relation.create(entity.id, kb.id, RelationType.HAS_ACCOUNT, label=why[:200])
            for proof in user["proofs"]:
                if proof["handle"].casefold() == value.casefold() and (field == "domain") == (
                    proof["platform"] == "Website"
                ):
                    continue  # the account it was looked up from
                pmd: dict[str, Any] = {"platform": proof["platform"], "keybase": user["username"],
                                       "origin": "verified: proved on Keybase" if verified else "proved on Keybase by the same user",
                                       "profile": {"display_name": user["full_name"]} if user["full_name"] else {}}  # fmt: skip
                if verified:
                    pmd["verified"] = True
                acct = Entity.create(EntityType.SOCIAL_PROFILE, proof["url"], label=f"{proof['platform']}: {proof['handle']}",
                                     source_module=self.name, confidence=0.95 if verified else 0.75,
                                     depth=depth, metadata=pmd)  # fmt: skip
                yield acct
                yield Relation.create(kb.id, acct.id, RelationType.HAS_ACCOUNT, label="Proved on Keybase")

    async def _bluesky(
        self, session: HttpClient, entity: Entity, domain: str, depth: int
    ) -> AsyncIterator[Entity | Relation]:
        url = f"https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle={quote(domain)}"
        async with session.get(url) as resp:
            if resp.status != 200:
                return
            did = (await resp.json()).get("did")
        if not did:
            return
        async with session.get(
            f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote(domain)}"
        ) as resp:
            prof = await resp.json() if resp.status == 200 else {}
        acct = Entity.create(EntityType.SOCIAL_PROFILE, f"https://bsky.app/profile/{domain}",
                             label=f"Bluesky: {prof.get('displayName') or domain}", source_module=self.name,
                             confidence=0.95, depth=depth,
                             metadata={"platform": "Bluesky", "verified": True, "did": did,
                                       "origin": "verified: the website is their Bluesky handle (Bluesky checks the domain)",
                                       "profile": {k: v for k, v in {"display_name": prof.get("displayName"),
                                                                      "bio": prof.get("description"),
                                                                      "avatar_url": prof.get("avatar")}.items() if v}})  # fmt: skip
        yield acct
        yield Relation.create(entity.id, acct.id, RelationType.HAS_ACCOUNT, label="The website is their Bluesky handle")
