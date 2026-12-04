"""Archived copies of the pages a person search finds: what they said, even after they were changed or deleted.

Pages about people change: a club removes a member list, a news site edits a story, a paste is taken down,
a team page drops someone who left. The Internet Archive often kept a copy. For each page a person search
finds (web mentions, search dorks, news, the same picture), this module asks the archive for its copies and
reads the newest one:

* when it was first and last archived, and how many different versions there are;
* the title and description it showed;
* the email addresses and the social accounts it named, each becoming a candidate (a known email address
  on the page also makes the page itself score higher).

Only the archive is contacted, never the site or the person. At most ``MAX_PAGES`` pages per search.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import ClassVar
from urllib.parse import quote, urlsplit

from argus.core.http import HttpClient, read_limited
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule
from argus.modules.identity.deep_person import _emails
from argus.modules.identity.profile_history import page_facts
from argus.modules.identity.web_mentions import social_profile

CDX = ("https://web.archive.org/cdx/search/cdx?url={}&output=json&fl=timestamp,statuscode,digest"
       "&filter=statuscode:200&collapse=digest&limit=300")  # fmt: skip
SNAPSHOT = "https://web.archive.org/web/{}id_/{}"
MAX_PAGES = 12
MAX_PAGE_BYTES = 600_000
MAX_EMAILS = 5
MAX_LINKS = 8
CATEGORIES = {"mention", "image_match"}
GENERIC_LOCAL = re.compile(r"^(info|contact|hello|admin|support|sales|news|newsdesk|editor|editorial|press|media|"
                           r"office|enquiries|help|team|webmaster|privacy|legal|jobs|careers|marketing|abuse|noreply|"
                           r"no-reply|subscriptions?)$")  # fmt: skip


def _date(stamp: str) -> str:
    return f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}" if len(stamp) >= 8 else stamp


def personal_emails(page: bytes, host: str) -> list[str]:
    """Addresses on the page that could be a person's: not the site's own role addresses (news@, info@...)."""
    out = []
    for address in _emails(page):
        local, _, domain = address.partition("@")
        if GENERIC_LOCAL.match(local) or (domain == host and not re.search(r"[a-z]{2,}[._-][a-z]{2,}", local)):
            continue
        out.append(address)
    return out[:MAX_EMAILS]


class PageArchiveModule(BaseModule):
    name = "page_archive"
    description = (
        "Archived copies of the pages found about a person (Internet Archive): what they said, even after being "
        "changed or deleted, and the email addresses and accounts they named"
    )
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.URL]
    third_party_safe = True  # the Internet Archive only
    enrichment = True  # the pages are found at a search's depth limit
    attack_techniques = ("T1593", "T1594")
    rate_limits: ClassVar[dict[str, float]] = {"web.archive.org": 1.0}

    def __init__(self) -> None:
        super().__init__()
        self.read = 0

    def can_handle(self, entity: Entity) -> bool:
        md = entity.metadata or {}
        return (super().can_handle(entity) and 1 <= entity.depth <= 2 and md.get("category") in CATEGORIES
                and entity.value.startswith(("https://", "http://")) and self.read < MAX_PAGES)  # fmt: skip

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        if self.read >= MAX_PAGES:
            return
        self.read += 1
        url = entity.value
        async with session.get(CDX.format(quote(url, safe=""))) as resp:
            if resp.status != 200:
                return
            rows = await resp.json()
        stamps = [r[0] for r in (rows or [])[1:] if isinstance(r, list) and r and str(r[0]).isdigit()]
        if not stamps:
            entity.metadata["archive"] = {"archived": False}
            return
        newest = stamps[-1]
        archive_url = f"https://web.archive.org/web/{newest}/{url}"
        async with session.get(SNAPSHOT.format(newest, url)) as resp:
            if resp.status != 200:
                return
            raw = await read_limited(resp, MAX_PAGE_BYTES)
        if raw is None:
            entity.metadata["archive"] = {"archived": True, "versions": len(stamps), "archive_url": archive_url}
            return  # too large to read: not a page about a person
        host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
        facts = page_facts(raw.decode("utf-8", "ignore"))
        emails = personal_emails(raw, host)
        links = [link for link in facts["links"]
                 if (urlsplit(link).hostname or "").lower().removeprefix("www.") != host][:MAX_LINKS]  # fmt: skip
        entity.metadata["archive"] = {
            "archived": True, "first_archived": _date(stamps[0]), "last_archived": _date(newest),
            "versions": len(stamps), "archive_url": archive_url, "title": facts["title"],
            "description": facts["description"], "emails": emails, "links": links,
        }  # fmt: skip
        when = _date(newest)
        for address in emails:
            found = Entity.create(EntityType.EMAIL, address, source_module=self.name, confidence=0.4,
                                  depth=entity.depth + 1,
                                  metadata={"origin": f"on an archived copy of {url} ({when})", "archive_url": archive_url})  # fmt: skip
            yield found
            yield Relation.create(entity.id, found.id, RelationType.ASSOCIATED_WITH, confidence=0.4,
                                  label=f"Named on the archived page ({when})")  # fmt: skip
        for link in links:
            platform = (social_profile(link) or (host, ""))[0]
            linked = Entity.create(EntityType.SOCIAL_PROFILE, link, label=f"{platform}: {link.rstrip('/').rsplit('/', 1)[-1]}",
                                   source_module=self.name, confidence=0.4, depth=entity.depth + 1,
                                   metadata={"platform": platform, "archive_url": archive_url,
                                             "origin": f"linked from an archived copy of {url} ({when})"})  # fmt: skip
            yield linked
            yield Relation.create(entity.id, linked.id, RelationType.ASSOCIATED_WITH, confidence=0.4,
                                  label=f"Linked from the archived page ({when})")  # fmt: skip
