"""Profiles behind sign-in walls, as a web search engine summarises them.

LinkedIn, X and Facebook show automated visitors a sign-in page instead of a public profile, so Argus can't
read those profiles itself. With a SocialFetch key, ``profile_viewer`` reads them in full. Without one, this
module asks the web search engine (the same Brave Search key or credits as ``web_mentions``) about that exact
profile, and keeps what the search engine shows of it publicly in its result:

* **LinkedIn**: the name, headline, current employer ("Experience"), education and location that the
  result's title and summary list, for example ``Jane Doe - Data Engineer - Acme | LinkedIn`` and
  ``Experience: Acme · Education: University of Leeds · Location: Leeds``;
* **X and Facebook**: the name and the summary.

Only a result for that same profile address is used, never one for a similar name. It is a search engine's
copy, so it can be out of date and holds less than the profile itself (no past jobs): the investigator
confirms the account before anything it shows is learned. At most ``MAX_LOOKUPS`` searches per scan.
"""

from __future__ import annotations

import html
import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from argus.accounts.connect_client import available, lookup
from argus.accounts.connectors import ConnectError
from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.modules.base import BaseModule
from argus.modules.identity.profile_viewer import target_of
from argus.modules.identity.web_mentions import display_name, social_profile

MAX_LOOKUPS = 5
SITES = {"LinkedIn": "linkedin.com", "X": "x.com", "Facebook": "facebook.com"}  # always (or usually) walled
DETAIL_KEYS = ("display_name", "bio", "location", "company")
LABELS = {"Experience": "company", "Education": "education", "Location": "location"}
DASHES = re.compile(r"\s+[-\u2013\u2014|]\s+")  # hyphen, en and em dashes, bar


def _clean(text: str) -> str:
    text = html.unescape(re.sub(r"<[^>]+>", "", text or ""))
    return re.sub(r"\s+", " ", text).strip()


def linkedin_summary(title: str, description: str) -> dict[str, Any]:
    """What a LinkedIn profile's search result shows: name, headline, employer, education, location."""
    title = re.sub(r"\s*[|·-]\s*LinkedIn\s*$", "", _clean(title), flags=re.I)
    parts = [p.strip() for p in DASHES.split(title) if p.strip()]
    desc = _clean(description).rstrip(".… ")
    facts: dict[str, Any] = {}
    for label, key in LABELS.items():
        found = re.search(rf"\b{label}:\s*([^·|]+?)\s*(?:·|\||$)", desc)
        if found:
            value = found.group(1).strip().rstrip(".…").strip()
            if value:
                facts[key] = [value] if key == "education" else value
    about = re.sub(r"\b(?:Experience|Education|Location):\s*[^·|]+", "", desc)
    about = re.sub(r"[\d,.]+\+?\s*(?:connections|followers)\s+on\s+LinkedIn\.?", "", about, flags=re.I)
    about = re.sub(r"View\s[^.]{0,120}?profile on LinkedIn[^.]*\.?", "", about, flags=re.I)
    about = re.sub(r"(?:\s*·\s*)+", " · ", about).strip(" ·.")
    name = display_name(parts[0]) if parts else ""
    headline = " - ".join(parts[1:])
    if not facts.get("company"):
        at = re.search(r"\bat\s+(.{2,80})$", headline)
        if at:
            facts["company"] = at.group(1).strip()
        elif len(parts) >= 3:
            facts["company"] = parts[-1]  # "Name - Role - Company"
    facts["display_name"] = name
    facts["bio"] = " · ".join(x for x in (headline, about) if x)[:600]
    return {k: v for k, v in facts.items() if v not in ("", None, [])}


def summary(platform: str, title: str, description: str) -> dict[str, Any]:
    """The profile facts a search result shows, for any platform."""
    if platform == "LinkedIn":
        return linkedin_summary(title, description)
    facts = {"display_name": display_name(_clean(title)), "bio": _clean(description)[:600]}
    return {k: v for k, v in facts.items() if v}


class ProfileSnippetsModule(BaseModule):
    name = "profile_snippets"
    description = (
        "Public LinkedIn, X and Facebook profiles behind a sign-in page, as the web search engine summarises "
        "them: name, headline, employer, education, location (search engine; own key or credits)"
    )
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.SOCIAL_PROFILE]
    third_party_safe = True  # asks a search engine; never contacts the profile or the person
    enrichment = True
    attack_techniques = ("T1593.002",)

    def __init__(self) -> None:
        super().__init__()
        self.spent = 0

    @classmethod
    def is_configured(cls) -> bool:
        return available("web_search")

    def can_handle(self, entity: Entity) -> bool:
        if not super().can_handle(entity) or entity.depth > 1 or self.spent >= MAX_LOOKUPS:
            return False
        found = target_of(entity.value)
        if found is None or found[0] not in SITES:
            return False
        if available("socialfetch"):
            return False  # profile_viewer reads the whole profile
        profile = entity.metadata.get("profile") or {}
        return not any(profile.get(k) for k in DETAIL_KEYS)

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        found = target_of(entity.value)
        mine = social_profile(entity.value)
        if found is None or mine is None or self.spent >= MAX_LOOKUPS:
            return
        platform, params = found
        handle = params.get("handle") or params.get("profile") or entity.value.rstrip("/").rsplit("/", 1)[-1]
        query = f'"{handle}" site:{SITES[platform]}'
        self.spent += 1
        try:
            answer = await lookup(session, "web_search", "web", {"q": query})
        except ConnectError as exc:
            self.report_error("web_search", exc.detail)
            return
        results = ((answer.get("web") or {}).get("results") or []) if not answer.get("not_found") else []
        target = mine[1].lower()
        for r in results:
            other = social_profile(str(r.get("url") or ""))
            if other is None or other[1].lower() != target:
                continue  # another profile, perhaps a namesake: never used
            facts = summary(platform, str(r.get("title") or ""), str(r.get("description") or ""))
            if not facts:
                break
            profile = entity.metadata.setdefault("profile", {})
            for key, value in facts.items():
                if not profile.get(key):
                    profile[key] = value
            entity.metadata["search_summary"] = {"via": "web search", "query": query, "found": True}
            return
        entity.metadata["search_summary"] = {"via": "web search", "query": query, "found": False}
        return
        yield  # pragma: no cover - an enrichment: it adds to the profile, it finds nothing new
