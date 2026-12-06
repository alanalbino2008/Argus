"""The hours of the day an account posts at, from its public posts: Bluesky, Mastodon and GitHub.

Reads the times of an account's most recent public activity, through each site's own public API:

* **Bluesky**: its latest posts and replies (reposts of other people's posts are left out);
* **Mastodon** (mastodon.social): its latest posts, without boosts;
* **GitHub**: its public events of the last 90 days (pushes, issues, comments...), with the GitHub token
  when one is set.

Only the times are kept, as counts per hour of the day (UTC), with the busiest hours and the quiet stretch
(see :mod:`argus.intel.activity_hours`). The person search compares them with the confirmed accounts' hours.
Nothing is posted, followed or liked, and no account is needed.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, ScanConfig
from argus.intel.activity_hours import profile
from argus.modules.base import BaseModule
from argus.modules.identity.github_org import github_headers

PLATFORMS = {"Bluesky", "Mastodon.social", "GitHub"}


def _handle(entity: Entity) -> str:
    handle = str(entity.metadata.get("username") or "")
    if not handle:
        path = [p for p in urlsplit(entity.value).path.split("/") if p]
        handle = path[-1] if path else ""
    return handle.lstrip("@").strip()


class AccountActivityModule(BaseModule):
    name = "account_activity"
    description = "The hours of the day an account posts at (Bluesky, Mastodon, GitHub public activity)"
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.SOCIAL_PROFILE]
    enrichment = True  # accounts are often found at a search's depth limit
    third_party_safe = True  # the sites' public APIs only
    attack_techniques = ("T1593.001",)
    rate_limits: ClassVar[dict[str, float]] = {"public.api.bsky.app": 2.0, "mastodon.social": 1.0,
                                               "api.github.com": 1.0}  # fmt: skip

    def can_handle(self, entity: Entity) -> bool:
        return (super().can_handle(entity) and entity.metadata.get("platform") in PLATFORMS
                and "activity" not in entity.metadata and bool(_handle(entity)))  # fmt: skip

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        platform = str(entity.metadata["platform"])
        handle = _handle(entity)
        try:
            stamps = await {"Bluesky": _bluesky, "Mastodon.social": _mastodon, "GitHub": _github}[platform](
                session, handle
            )
        except Exception as exc:  # a site that is down: the rest of the search carries on
            self.report_error(platform, exc)
            return
        found = profile(stamps, f"{platform} public posts" if platform != "GitHub" else "GitHub public activity")
        entity.metadata["activity"] = found or {"posts": len(stamps), "too_few": True}
        return
        yield  # pragma: no cover - this module only enriches


async def _json(session: HttpClient, url: str, headers: dict[str, str] | None = None) -> Any:
    async with session.get(url, headers=headers or {"Accept": "application/json"}) as resp:
        return await resp.json(content_type=None) if resp.status == 200 else None


async def _bluesky(session: HttpClient, handle: str) -> list[str]:
    actor = handle if "." in handle else f"{handle}.bsky.social"
    data = await _json(
        session, f"https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor={quote(actor)}&limit=100"
    )
    out = []
    for item in (data or {}).get("feed") or []:
        post = item.get("post") or {}
        if item.get("reason") or str((post.get("author") or {}).get("handle") or "").lower() != actor.lower():
            continue  # a repost of someone else's post: its time is theirs
        out.append(str((post.get("record") or {}).get("createdAt") or ""))
    return out


async def _mastodon(session: HttpClient, handle: str) -> list[str]:
    account = await _json(session, f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(handle)}")
    if not isinstance(account, dict) or not account.get("id"):
        return []
    statuses = await _json(
        session,
        f"https://mastodon.social/api/v1/accounts/{quote(str(account['id']))}/statuses?limit=40&exclude_reblogs=true",
    )
    return [str(s.get("created_at") or "") for s in statuses or [] if isinstance(s, dict)]


async def _github(session: HttpClient, handle: str) -> list[str]:
    events = await _json(session, f"https://api.github.com/users/{quote(handle)}/events/public?per_page=100",
                         github_headers())  # fmt: skip
    return [str(e.get("created_at") or "") for e in events or [] if isinstance(e, dict)]
