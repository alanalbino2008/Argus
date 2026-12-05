"""Search-engine "dorks" for a person: targeted web searches built from everything known about them.

One plain search for a name returns the most popular namesakes. Investigators narrow it with search
operators ("dorks"): the exact name together with one thing known about the person, or limited to the
kind of site where people like them appear. This module runs that plan through the web search engine
(the Brave Search API key set in the owner console), starting from the person's name or a known username:

* **the name with each known detail on its own**: the town, the employer, each past employer and each
  school or college (``"Jane Doe" "Royal Mail"``). Together in one search they would only find pages
  that mention all of them;
* **pages titled with the name** (``intitle:"Jane Doe"``): profiles, articles, team pages;
* **LinkedIn and Facebook profiles** (``site:linkedin.com/in``, ``site:facebook.com``) on their own, so
  the other networks don't crowd them out;
* **posts** that name the person on Instagram, TikTok, X, Threads and YouTube, and LinkedIn posts and
  articles (``site:linkedin.com/posts``): tagged photos, comments and write-ups by others;
* **link-in-bio pages** (Linktree, Beacons, about.me, Carrd...): one page that lists someone's accounts;
* **people and company directories** (RocketReach, ZoomInfo, The Org, Crunchbase, 192.com...);
* **school, college and university sites** (``site:ac.uk``, ``site:sch.uk``, ``site:edu``) when a
  school is known: results, prizes, newsletters, alumni pages;
* **communities** (Reddit, Medium, GitHub, SoundCloud, Pinterest...);
* the name with **each known username** (pages that tie the two together), and a long name's short form
  ("Alan Albino Pathippillil" as "Alan Pathippillil") with the town and employer and on LinkedIn;
* for an **email address**: its own part (``jane.example84``) as a handle on other sites;
* for a **phone number**: each way people write it, searched on its own (``"07700 900123"``,
  ``"+44 7700 900123"``, ``"07700900123"``, ``"+44 (0)7700 900123"``, ``"(415) 555-2671"``...), because a
  search engine matches a number only as written; then the number on classified ads and marketplaces, on
  social networks, in business listings and directories, in CVs and documents, and in WhatsApp
  ``wa.me`` links people put in their bios;
* for a **username**: the handle on the sites people reuse handles on (TikTok, Pinterest, Reddit,
  SoundCloud, Twitch, GitHub, YouTube, Snapchat, VSCO, Spotify, Steam) and link-in-bio pages, pages
  titled with it, and posts that mention or tag ``@handle``.

Every result is checked before it is kept: the name (or the handle) must really appear in its title,
summary or address, so the search engine's near misses are dropped. A result is a possibility, never an
identification: each one becomes a candidate scored against what is known (a page that names the known
employer, town or school scores higher) for the investigator to confirm or reject. The searches go to the
search engine only, never to the pages or the person. At most ``MAX_SEARCHES`` searches per name and
``MAX_HANDLE_SEARCHES`` per username.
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
from argus.modules.identity.phone_recon import describe
from argus.modules.identity.web_mentions import MAX_QUERY, kind_of, mention_entities, name_pattern, phone_pattern

MAX_SEARCHES = 22
MAX_HANDLE_SEARCHES = 4
MAX_PHONE_SEARCHES = 11
MAX_PHONE_FORMS = 6
MAX_CONTEXT = 8  # known details searched with the name, one at a time
MAX_KEPT = 30
HUBS = ("linktr.ee", "beacons.ai", "about.me", "carrd.co", "bio.link", "lnk.bio", "linkin.bio", "solo.to")
DIRECTORIES = ("rocketreach.co", "theorg.com", "zoominfo.com", "crunchbase.com", "192.com", "contactout.com",
               "signalhire.com", "apollo.io")  # fmt: skip
EDUCATION = ("ac.uk", "sch.uk", "edu")
COMMUNITIES = ("reddit.com", "medium.com", "github.com", "soundcloud.com", "pinterest.com", "quora.com",
               "twitch.tv", "tumblr.com", "vsco.co", "substack.com")  # fmt: skip
GENERIC_LOCAL = {"info", "contact", "admin", "hello", "sales", "support", "office", "enquiries", "mail", "team",
                 "noreply", "no-reply", "accounts", "billing", "help", "jobs", "careers", "press", "media"}  # fmt: skip
SOCIAL_POSTS = ("instagram.com", "tiktok.com", "x.com", "twitter.com", "threads.net", "youtube.com")
MARKETPLACES = ("gumtree.com", "craigslist.org", "facebook.com/marketplace", "ebay.co.uk", "ebay.com", "preloved.co.uk",
                "vinted.co.uk", "olx.", "kijiji.ca", "locanto.com", "leboncoin.fr", "kleinanzeigen.de")  # fmt: skip
PHONE_SOCIAL = ("facebook.com", "instagram.com", "linkedin.com", "x.com", "tiktok.com", "twitter.com")
LISTINGS = ("yell.com", "yelp.com", "yelp.co.uk", "checkatrade.com", "trustpilot.com", "192.com", "freeindex.co.uk",
            "cylex-uk.co.uk", "bark.com", "nextdoor.com", "yellowpages.com")  # fmt: skip
HANDLE_SITES = ("tiktok.com", "pinterest.com", "reddit.com", "soundcloud.com", "twitch.tv", "github.com",
                "youtube.com", "snapchat.com", "vsco.co", "open.spotify.com", "steamcommunity.com", "tumblr.com")  # fmt: skip


def any_site(subject: str, sites: tuple[str, ...]) -> str:
    """``subject (site:a OR site:b ...)`` with as many of the sites, in order, as fit in one search."""
    for n in range(len(sites), 0, -1):
        query = f"{subject} ({' OR '.join(f'site:{s}' for s in sites[:n])})" if n > 1 else f"{subject} site:{sites[0]}"
        if len(query) <= MAX_QUERY:
            return query
    return subject


def _clean(value: Any) -> str:
    return " ".join(str(value or "").replace('"', " ").split())[:60]


def context_of(hints: dict[str, Any]) -> list[str]:
    """The known details worth searching with the name: town, employer, past employers, schools."""
    found = [hints.get("employer"), hints.get("city"), *(hints.get("past_employers") or []),
             *(hints.get("schools") or [])]  # fmt: skip
    out: list[str] = []
    for value in (_clean(v) for v in found):
        if len(value) >= 3 and value.lower() not in {o.lower() for o in out}:
            out.append(value)
    return out[:MAX_CONTEXT]


def short_name(name: str) -> str:
    """The first and last of three or more names ("Alan Albino Pathippillil" -> "Alan Pathippillil"): how
    people with middle names are often listed. "" when the name has fewer words."""
    words = name.split()
    return f"{words[0]} {words[-1]}" if len(words) >= 3 else ""


def handles_of(hints: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for value in hints.get("usernames") or []:
        handle = str(value).strip().lstrip("@")
        if re.fullmatch(r"[A-Za-z0-9._-]{3,40}", handle) and handle.lower() not in {h.lower() for h in out}:
            out.append(handle)
    return out[:3]


def name_plan(name: str, hints: dict[str, Any]) -> list[tuple[str, str]]:
    """(what it looks for, the search) for a person's name."""
    quoted = f'"{name}"'
    context = context_of(hints)
    plan = [(f"with {c}", f'{quoted} "{c}"') for c in context]
    # Pages that give both the name and a known handle tie the two together.
    plan += [(f"with the username {h}", f'{quoted} "{h}"') for h in handles_of(hints)]
    short = short_name(name)
    if short:
        plan += [(f"as {short} with {c}", f'"{short}" "{c}"') for c in context[:2]]
        plan.append((f"as {short} on LinkedIn", f'"{short}" site:linkedin.com/in'))
    plan += [
        ("pages titled with the name", f"intitle:{quoted}"),
        ("LinkedIn profiles", f"{quoted} site:linkedin.com/in"),
        ("Facebook", f"{quoted} site:facebook.com"),
        ("posts on Instagram, TikTok, X, Threads and YouTube", any_site(quoted, SOCIAL_POSTS)),
        ("LinkedIn posts and articles", f"{quoted} (site:linkedin.com/posts OR site:linkedin.com/pulse)"),
        ("link-in-bio pages", any_site(quoted, HUBS)),
        ("people and company directories", any_site(quoted, DIRECTORIES)),
    ]
    if hints.get("schools"):
        plan.append(("school, college and university sites", any_site(quoted, EDUCATION)))
    plan.append(("communities", any_site(quoted, COMMUNITIES)))
    return plan[:MAX_SEARCHES]


def handle_plan(handle: str) -> list[tuple[str, str]]:
    quoted = f'"{handle}"'
    return [("the handle on other sites", any_site(quoted, HANDLE_SITES)),
            ("link-in-bio pages", any_site(quoted, HUBS)),
            ("pages titled with the handle", f"intitle:{quoted}"),
            ("posts mentioning or tagging the handle", any_site(f'"@{handle}"', SOCIAL_POSTS))][:MAX_HANDLE_SEARCHES]  # fmt: skip


def phone_forms(facts: dict[str, Any]) -> list[str]:
    """The ways people write a number, most common first: a search engine finds a number only as written."""
    national = str(facts.get("national") or "")
    digits = "".join(c for c in national if c.isdigit())
    international = str(facts.get("international") or "")
    forms = [national, international, digits, str(facts.get("e164") or "")]
    if national.startswith("0") and international.startswith("+"):
        code, _, rest = international.partition(" ")
        forms.append(f"{code} (0){rest}")  # "+44 (0)7700 900123": the UK and European habit
    groups = re.findall(r"\d+", national)
    if len(groups) >= 2:
        forms += ["-".join(groups), ".".join(groups)]  # 415-555-2671, 415.555.2671, 07700-900123
    out: list[str] = []
    for form in forms:
        if len("".join(c for c in form if c.isdigit())) >= 7 and form not in out:
            out.append(form)
    return out[:MAX_PHONE_FORMS]


def phone_plan(facts: dict[str, Any]) -> list[tuple[str, str]]:
    """(what it looks for, the search) for a valid phone number."""
    forms = phone_forms(facts)
    if not forms:
        return []
    main = f'"{forms[0]}"'
    plan = [(f"written as {f}", f'"{f}"') for f in forms]
    plan += [
        ("classified ads and marketplaces", any_site(main, MARKETPLACES)),
        ("social networks", any_site(main, PHONE_SOCIAL)),
        ("business listings and directories", any_site(main, LISTINGS)),
        ("CVs and documents", f"{main} (filetype:pdf OR filetype:doc OR filetype:docx)"),
        ("WhatsApp links", f'"wa.me/{str(facts.get("e164") or "").lstrip("+")}"'),
    ]
    return plan[:MAX_PHONE_SEARCHES]


class PersonDorksModule(BaseModule):
    name = "person_dorks"
    description = (
        'Targeted web searches (search operators, "dorks") from what is known about a person: the name with '
        "each known town, employer and school, LinkedIn, Facebook, link-in-bio pages, directories, school sites "
        "and communities, and a username on the sites handles are reused on (search engine; own key)"
    )
    supported_entity_types: ClassVar[list[EntityType]] = [
        EntityType.PERSON, EntityType.USERNAME, EntityType.EMAIL, EntityType.PHONE]  # fmt: skip
    third_party_safe = True  # asks a search engine; never contacts the pages or the person
    timeout_factor = 4.0  # many searches, spaced out to keep within the search plan's rate
    attack_techniques = ("T1593.002",)

    @classmethod
    def is_configured(cls) -> bool:
        return available("web_search")

    def can_handle(self, entity: Entity) -> bool:
        return super().can_handle(entity) and entity.depth == 0  # the person's own details, not what is found

    def plan(self, entity: Entity, hints: dict[str, Any]) -> tuple[list[tuple[str, str]], re.Pattern[str] | None]:
        if entity.type == EntityType.PERSON:
            name = " ".join(entity.value.replace('"', " ").split())
            if len(name.split()) < 2 or len(name) > 80:
                return [], None  # a single word finds everyone
            short = short_name(name)
            pattern = name_pattern(name)
            if short:
                pattern = re.compile(f"(?:{pattern.pattern})|(?:{name_pattern(short).pattern})", re.I)
            return name_plan(name, hints), pattern
        if entity.type == EntityType.PHONE:
            facts = describe(entity.value)
            if not facts or not facts["valid"]:
                return [], None  # an invented or mistyped number: no search is worth paying for
            return phone_plan(facts), phone_pattern(facts["e164"].removeprefix(facts["dial_code"]))
        handle = entity.value.strip().lstrip("@")
        if entity.type == EntityType.EMAIL:
            # The address's own part is often the person's handle elsewhere (jane.example84@... -> jane.example84).
            handle = handle.split("@", 1)[0].split("+", 1)[0]
            if len(handle) < 5 or handle.isdigit() or handle.lower() in GENERIC_LOCAL:
                return [], None
            return handle_plan(handle)[:2], re.compile(
                r"(?<![A-Za-z0-9])@?" + re.escape(handle) + r"(?![A-Za-z0-9])", re.I
            )
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", handle):
            return [], None
        return handle_plan(handle), re.compile(r"(?<![A-Za-z0-9])@?" + re.escape(handle) + r"(?![A-Za-z0-9])", re.I)

    async def run(self, entity: Entity, session: HttpClient, config: ScanConfig) -> AsyncIterator[Entity | Relation]:
        hints = config.hints or {}
        plan, pattern = self.plan(entity, hints)
        if not plan or pattern is None:
            return
        context = [c.lower() for c in context_of(hints)]
        kept: dict[str, dict[str, Any]] = {}
        done: list[dict[str, Any]] = []
        for purpose, query in plan:
            try:
                answer = await lookup(session, "web_search", "web", {"q": query})
            except ConnectError as exc:
                self.report_error("web_search", exc.detail)
                if exc.status in (402, 502):
                    break  # no credits, or the key was refused: the other searches would fail too
                continue  # rate-limited even after waiting: carry on with the next search
            results = ((answer.get("web") or {}).get("results") or []) if not answer.get("not_found") else []
            found = 0
            for r in results:
                url = str(r.get("url") or "")
                title = str(r.get("title") or "")[:200]
                snippet = re.sub(r"<[^>]+>", "", str(r.get("description") or ""))[:400]
                text = f"{title} {snippet} {url}"
                if not url.startswith(("https://", "http://")) or not pattern.search(text):
                    continue  # a near miss: the search engine's guess, not a real mention
                found += 1
                lowered = text.lower()
                matched = [c for c in context if c in lowered]
                engines = list(r.get("engines") or [])
                if url in kept:
                    kept[url]["matched"] = list(dict.fromkeys([*kept[url]["matched"], *matched]))
                    kept[url]["engines"] = list(dict.fromkeys([*kept[url]["engines"], *engines]))
                    continue
                kept[url] = {"url": url, "title": title, "snippet": snippet, "kind": kind_of(url),
                             "age": r.get("age") or r.get("page_age"), "query": query, "matched": matched,
                             "engines": engines}  # fmt: skip
            done.append({"looked_for": purpose, "query": query, "results": len(results), "kept": found,
                         "engines": answer.get("engines") or {}})  # fmt: skip
        entity.metadata["dorks"] = {"searches": done, "kept": len(kept)}
        # Pages that also name a known detail first: they are the likeliest to be about this person.
        # Then pages more search engines found: each indexes the web differently, so agreement counts.
        ranked = sorted(
            kept.values(), key=lambda m: (-len(m["matched"]), -len(m["engines"]), m["kind"] != "social media")
        )
        for mention in ranked[:MAX_KEPT]:
            for item in mention_entities(self.name, entity, mention):
                yield item
