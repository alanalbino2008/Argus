"""Public Git history beyond GitHub: GitLab, Codeberg and Bitbucket.

:mod:`argus.modules.identity.git_identity` reads a developer's GitHub commits. Many developers also keep code
on GitLab, on Codeberg (the non-profit Forgejo host popular with privacy-minded developers) or on Bitbucket,
often under the same username and often committing with a different, more personal address. For a username,
this module looks at each host's public API:

* whether the account exists, with what it shows (name, place, website, bio, when it was opened);
* the **email addresses and names** the account's own commits are authored with, in its own (not forked)
  repositories, keeping only commits whose author looks like the account holder (their name or username), so a
  contributor's address is not taken for theirs;
* the **UTC offset** of those commits (GitLab and Codeberg keep it; Bitbucket stores UTC only), which shows the
  time zone they work in.

GitHub's and other hosts' private ``noreply`` addresses are skipped. Only public repositories are read, through
the hosts' public APIs. SourceHut has no unauthenticated API and is not covered.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.intel.names import similarity
from argus.modules.base import BaseModule
from argus.modules.identity.git_identity import timezone_summary, usable_email

MAX_REPOS = 4
MAX_COMMITS = 30
MIN_INSIDE = 5  # shortest handle trusted when it only appears inside a commit address
OFFSET = re.compile(r"([+-])(\d\d):?(\d\d)$")
RAW_AUTHOR = re.compile(r"^(.*?)\s*<([^>]+)>\s*$")


def offset_of(when: str) -> str | None:
    """ "+01:00" from an ISO time with an offset; None for UTC ("Z") or none."""
    match = OFFSET.search(str(when or "").strip())
    return f"{match.group(1)}{match.group(2)}:{match.group(3)}" if match else None


def is_holder(handle: str, shown: str, author_name: str, author_email: str) -> bool:
    """Whether a commit's author looks like the account holder (not a contributor or a bot)."""
    name, email = (author_name or "").strip(), (author_email or "").strip().lower()
    if not name and not email:
        return False
    if "bot" in name.lower().split() or "[bot]" in name.lower() or email.split("@")[0].endswith("bot"):
        return False
    local = email.split("@")[0]
    handle = handle.lower()
    # "jsmith" inside "jsmith.dev" is theirs; a short handle ("jo") inside "johnsmith" proves nothing
    inside = len(handle) >= MIN_INSIDE and handle in local.replace(".", "").replace("_", "").replace("-", "")
    return (name.lower() == handle or local == handle or inside
            or (bool(shown) and similarity(shown, name, kind="person") >= 0.9))  # fmt: skip


def summarise(handle: str, shown: str, commits: list[tuple[str, str, str]]) -> dict[str, Any]:
    """From (author name, author email, date) triples: the holder's addresses, names and time zone."""
    emails: Counter[str] = Counter()
    names: Counter[str] = Counter()
    offsets = []
    for name, email, when in commits:
        if not is_holder(handle, shown, name, email):
            continue
        if usable_email(email):
            emails[email.strip().lower()] += 1
        if name:
            names[name.strip()] += 1
        offset = offset_of(when)
        if offset:
            offsets.append(offset)
    return {"emails": emails.most_common(5), "names": [n for n, _ in names.most_common(3)],
            "timezone": timezone_summary(offsets)}  # fmt: skip


class CodeHostsModule(BaseModule):
    name = "code_hosts"
    description = ("GitLab, Codeberg and Bitbucket: the account, the addresses and names its commits are authored "
                   "with, and its usual time zone")  # fmt: skip
    supported_entity_types: ClassVar[list[EntityType]] = [EntityType.USERNAME]
    third_party_safe = True
    attack_techniques = ("T1593.003", "T1589.002")
    rate_limits: ClassVar[dict[str, float]] = {"gitlab.com": 0.5, "codeberg.org": 0.5, "api.bitbucket.org": 0.5}

    def can_handle(self, entity: Entity) -> bool:
        return (entity.type == EntityType.USERNAME and entity.depth <= 1
                and bool(re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._-]{1,38}", entity.value.strip())))  # fmt: skip

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        handle = entity.value.strip().lstrip("@")
        for platform, reader in (("GitLab", self._gitlab), ("Codeberg", self._codeberg),
                                 ("Bitbucket", self._bitbucket)):  # fmt: skip
            try:
                found = await reader(session, handle)
            except Exception as exc:  # one host failing never stops the others
                self.report_error(platform, exc)
                continue
            if found is None:
                continue
            for item in self._emit(entity, handle, platform, found):
                yield item

    def _emit(self, entity: Entity, handle: str, platform: str, found: dict[str, Any]) -> list[Entity | Relation]:
        depth = entity.depth + 1
        summary = summarise(handle, found["facts"].get("display_name") or "", found["commits"])
        facts = {k: v for k, v in found["facts"].items() if v not in (None, "", [])}
        md: dict[str, Any] = {"platform": platform, "profile": facts, "origin": f"{platform} account with this username",
                              "commit_names": summary["names"]}  # fmt: skip
        if summary["timezone"]:
            md["timezone"] = summary["timezone"]
        account = Entity.create(EntityType.SOCIAL_PROFILE, found["url"], label=f"{platform}: {handle}",
                                source_module=self.name, confidence=0.7, depth=depth, metadata=md)  # fmt: skip
        out: list[Entity | Relation] = [account, Relation.create(entity.id, account.id, RelationType.HAS_ACCOUNT,
                                                                 label=f"{platform} account")]  # fmt: skip
        for address, count in summary["emails"]:
            mail = Entity.create(EntityType.EMAIL, address, source_module=self.name, confidence=0.85, depth=depth,
                                 metadata={"origin": "git_commit_metadata", "username": handle, "host": platform,
                                           "commits": count})  # fmt: skip
            out += [mail, Relation.create(account.id, mail.id, RelationType.BELONGS_TO, confidence=0.85,
                                          label=f"Commits on {platform} with this address ({count})")]  # fmt: skip
        return out

    async def _gitlab(self, session: HttpClient, handle: str) -> dict[str, Any] | None:
        base = "https://gitlab.com/api/v4"
        async with session.get(f"{base}/users", params={"username": handle}) as resp:
            users = await resp.json(content_type=None) if resp.status == 200 else []
        if not users or not isinstance(users, list):
            return None
        user = users[0]
        async with session.get(f"{base}/users/{user['id']}") as resp:
            detail = await resp.json(content_type=None) if resp.status == 200 else {}
        facts = {"display_name": user.get("name"), "location": detail.get("location"), "bio": detail.get("bio"),
                 "website": detail.get("website_url"), "company": detail.get("organization"),
                 "public_email": detail.get("public_email"), "created": str(detail.get("created_at") or "")[:10],
                 "job_title": detail.get("job_title"), "avatar_url": user.get("avatar_url")}  # fmt: skip
        commits: list[tuple[str, str, str]] = []
        async with session.get(f"{base}/users/{user['id']}/projects",
                               params={"per_page": "20", "order_by": "last_activity_at"}) as resp:  # fmt: skip
            projects = await resp.json(content_type=None) if resp.status == 200 else []
        own = [p for p in projects or [] if isinstance(p, dict) and not p.get("forked_from_project")][:MAX_REPOS]
        for p in own:
            async with session.get(f"{base}/projects/{p['id']}/repository/commits",
                                   params={"per_page": str(MAX_COMMITS)}) as resp:  # fmt: skip
                rows = await resp.json(content_type=None) if resp.status == 200 else []
            commits += [(str(c.get("author_name") or ""), str(c.get("author_email") or ""),
                         str(c.get("authored_date") or "")) for c in rows or [] if isinstance(c, dict)]  # fmt: skip
        return {"url": str(user.get("web_url") or f"https://gitlab.com/{handle}"), "facts": facts, "commits": commits}

    async def _codeberg(self, session: HttpClient, handle: str) -> dict[str, Any] | None:
        base = "https://codeberg.org/api/v1"
        async with session.get(f"{base}/users/{quote(handle)}") as resp:
            if resp.status != 200:
                return None
            user = await resp.json(content_type=None)
        facts = {"display_name": user.get("full_name"), "location": user.get("location"),
                 "bio": user.get("description"), "website": user.get("website"),
                 "public_email": user.get("email") if usable_email(user.get("email")) else None,
                 "created": str(user.get("created") or "")[:10], "avatar_url": user.get("avatar_url")}  # fmt: skip
        commits: list[tuple[str, str, str]] = []
        async with session.get(f"{base}/users/{quote(handle)}/repos", params={"limit": "20"}) as resp:
            repos = await resp.json(content_type=None) if resp.status == 200 else []
        own = [r for r in repos or [] if isinstance(r, dict) and not r.get("fork") and r.get("full_name")][:MAX_REPOS]
        for r in own:
            async with session.get(f"{base}/repos/{r['full_name']}/commits",
                                   params={"limit": str(MAX_COMMITS), "stat": "false", "verification": "false",
                                           "files": "false"}) as resp:  # fmt: skip
                rows = await resp.json(content_type=None) if resp.status == 200 else []
            for c in rows or []:
                author = (c.get("commit") or {}).get("author") or {} if isinstance(c, dict) else {}
                commits.append((str(author.get("name") or ""), str(author.get("email") or ""),
                                str(author.get("date") or "")))  # fmt: skip
        return {"url": f"https://codeberg.org/{handle}", "facts": facts, "commits": commits}

    async def _bitbucket(self, session: HttpClient, handle: str) -> dict[str, Any] | None:
        base = "https://api.bitbucket.org/2.0"
        async with session.get(f"{base}/repositories/{quote(handle)}",
                               params={"pagelen": "20", "sort": "-updated_on"}) as resp:  # fmt: skip
            if resp.status != 200:
                return None
            repos = (await resp.json(content_type=None)).get("values") or []
        own = [r for r in repos if isinstance(r, dict) and not r.get("parent") and r.get("full_name")][:MAX_REPOS]
        commits: list[tuple[str, str, str]] = []
        shown = ""
        for r in own:
            async with session.get(f"{base}/repositories/{r['full_name']}/commits",
                                   params={"pagelen": str(MAX_COMMITS)}) as resp:  # fmt: skip
                rows = (await resp.json(content_type=None)).get("values") or [] if resp.status == 200 else []
            for c in rows:
                author = c.get("author") or {}
                match = RAW_AUTHOR.match(str(author.get("raw") or ""))
                user = author.get("user") or {}
                if str(user.get("nickname") or "").lower() == handle.lower() and user.get("display_name"):
                    shown = shown or str(user["display_name"])
                if match:
                    commits.append((match.group(1), match.group(2), str(c.get("date") or "")))
        if not own:
            return None  # a workspace with no public repositories shows nothing
        return {"url": f"https://bitbucket.org/{handle}/", "facts": {"display_name": shown}, "commits": commits}
