"""Podcasts a person hosts, from Apple's podcast directory and the shows' own feeds.

People who host a podcast publish their name as its author and, in the feed, often their own email address
(``<itunes:owner>``: directories use it to confirm the show's owner) and the show's website. Apple's public
search API finds shows by author name, free and without a key; the feed is the show's public RSS file.

Each show is a record to check: names are shared, and the owner email is only kept when the feed's owner is
the person by name. Only the directory and the shows' feeds are asked.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.intel.names import similarity
from argus.modules.base import BaseModule

ITUNES = "https://itunes.apple.com/search"
ITUNES_NS = "{http://www.itunes.com/dtds/podcast-1.0.dtd}"
MATCH = 0.92
MAX_SHOWS = 8
MAX_FEEDS = 3
FEED_BYTES = 64 * 1024  # the channel details come before the episodes
EMAIL = re.compile(r"[^@\s<>]+@[^@\s<>]+\.[A-Za-z]{2,}")


def authors(text: str) -> list[str]:
    """``"Jane Doe, John Roe & Ann Poe"`` → the three names."""
    return [p.strip() for p in re.split(r",|&|\band\b|/|;", str(text or "")) if p.strip()]


def is_author(name: str, credit: str) -> bool:
    return any(similarity(name, a, kind="person") >= MATCH for a in authors(credit))


def shows(name: str, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in results:
        credit = " ".join(str(r.get("artistName") or "").split())
        if not credit or not is_author(name, credit):
            continue
        out.append({k: v for k, v in {
            "register": "Podcast", "name": name, "show": str(r.get("collectionName") or "").strip(),
            "credit": credit, "co_hosts": [a for a in authors(credit) if similarity(name, a, kind="person") < MATCH],
            "episodes": r.get("trackCount"), "genre": r.get("primaryGenreName"),
            "date": str(r.get("releaseDate") or "")[:10], "feed": r.get("feedUrl"),
            "url": str(r.get("collectionViewUrl") or "").split("?")[0] or None,
        }.items() if v not in (None, "", [])})  # fmt: skip
    return out[:MAX_SHOWS]


def _channel_head(body: bytes) -> str:
    """The feed up to its first episode, closed so it parses."""
    text = body.decode("utf-8", errors="replace")
    cut = text.find("<item")
    head = text[:cut] if cut >= 0 else text
    if "</channel>" not in head:
        head += "</channel></rss>"
    return head


def feed_details(name: str, body: bytes) -> dict[str, str]:
    """The show's website, language and, when the feed's owner is the person, the owner's email."""
    try:
        channel = SafeET.fromstring(_channel_head(body)).find("channel")
    except (ParseError, DefusedXmlException):
        return {}
    if channel is None:
        return {}
    out: dict[str, str] = {}
    link = (channel.findtext("link") or "").strip()
    if link.startswith(("http://", "https://")):
        out["website"] = link
    if lang := (channel.findtext("language") or "").strip():
        out["language"] = lang
    owner = channel.find(f"{ITUNES_NS}owner")
    if owner is not None:
        owner_name = (owner.findtext(f"{ITUNES_NS}name") or "").strip()
        email = (owner.findtext(f"{ITUNES_NS}email") or "").strip()
        if owner_name:
            out["owner"] = owner_name
        if email and EMAIL.fullmatch(email) and owner_name and is_author(name, owner_name):
            out["email"] = email
    return out


def as_record(s: dict[str, Any]) -> dict[str, Any]:
    about = f"Hosts {s.get('show') or 'a podcast'}"
    if s.get("co_hosts"):
        about += f" with {', '.join(s['co_hosts'][:3])}"
    bits = [f"{s['episodes']} episodes" if s.get("episodes") else "", s.get("genre") or ""]
    if any(bits):
        about += f" ({', '.join(b for b in bits if b)})"
    if s.get("email"):
        about += f"; feed owner email {s['email']}"
    if s.get("owner") and not s.get("email"):
        about += f"; feed owned by {s['owner']}"
    return {k: v for k, v in s.items() if k not in ("feed",)} | {"about": about}


class PodcastsModule(BaseModule):
    name = "podcasts"
    description = "Podcasts the person hosts (Apple's podcast directory), with each show's website and owner email"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.PERSON]
    third_party_safe = True
    attack_techniques = ("T1589.002", "T1593")
    rate_limits: ClassVar[dict[str, float]] = {"itunes.apple.com": 1.0}

    def can_handle(self, entity: Entity) -> bool:
        return entity.type == EntityType.PERSON and entity.depth == 0 and 2 <= len(entity.value.split()) <= 6

    async def _feed(self, session: HttpClient, url: str) -> bytes:
        async with session.get(url) as resp:
            if resp.status != 200:
                return b""
            content = getattr(resp, "content", None)
            if content is not None and hasattr(content, "read"):
                return bytes(await content.read(FEED_BYTES))
            return (await resp.read())[:FEED_BYTES]

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        name = " ".join(entity.value.split())
        params = {"term": name, "media": "podcast", "attribute": "authorTerm", "limit": "25"}
        async with session.get(ITUNES, params=params) as resp:
            if resp.status != 200:
                self.report_error("Apple Podcasts", f"HTTP {resp.status}")
                return
            body = await resp.json(content_type=None)
        results = body.get("results") if isinstance(body, dict) else None
        found = shows(name, [r for r in results or [] if isinstance(r, dict)])
        for show in found[:MAX_FEEDS]:
            feed = str(show.get("feed") or "")
            if not feed.startswith("https://"):
                continue
            try:
                show.update(feed_details(name, await self._feed(session, feed)))
            except Exception as exc:  # one show's feed failing keeps every show found
                self.report_error("podcast feed", exc)
        if found:
            entity.metadata["podcasts"] = [as_record(s) for s in found]
        return
        yield  # pragma: no cover - this module only adds records to the person
