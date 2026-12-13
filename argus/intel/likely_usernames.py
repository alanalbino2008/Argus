"""Usernames the person probably uses, worked out from what is known and found: offered, never assumed.

Argus already searches every known username, the local part of every known email address, the handle in every
known account link, and small variants of each (``jane.roe`` for ``jane_roe``). Three more sources of handles
are left over, and this module turns them into suggestions:

* **accounts found but not confirmed** that share one handle on two or more sites: the strongest of the three,
  because the handle is already in use by someone who looks like the person;
* **the name of their own website** (``janeroe.dev`` gives ``janeroe``, ``jroe.github.io`` gives ``jroe``);
* **handles built from a name and the year of birth** (``janeroe84``). The name search only checks these on
  GitHub, GitLab and Keybase; accepted, they are searched on every site the username search covers.

Each guess says where it came from. Accepted guesses are searched like any username, but accounts found from
them are graded *possible* (see :func:`argus.intel.subjects.searches`): a guessed handle may belong to anyone.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from argus.intel import subjects as S
from argus.intel.profiles import GENERIC_HOSTS, _host
from argus.modules.identity.name_guesser import handles as name_handles

MAX_GUESSES = 15
HANDLE = re.compile(r"[a-z0-9][a-z0-9._-]{2,29}")
# Hosts where the person's own name is the first label: jroe.github.io, janeroe.substack.com.
PERSONAL_SUBDOMAINS = ("github.io", "gitlab.io", "wordpress.com", "blogspot.com", "substack.com", "tumblr.com",
                       "netlify.app", "vercel.app", "carrd.co", "neocities.org", "medium.com", "bearblog.dev",
                       "micro.blog", "pages.dev")  # fmt: skip
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "me", "ltd", "plc", "edu"}  # co.uk, com.au...
NOT_PERSONAL = {"www", "blog", "mail", "home", "shop", "my", "app", "web", "site", "info", "contact", "about"}


def website_handle(url: str) -> str | None:
    """The name in a personal website's address, when it looks like a handle."""
    host = _host(url)
    if not host or host in GENERIC_HOSTS or host in PERSONAL_SUBDOMAINS:
        return None
    labels = host.split(".")
    if any(host.endswith("." + p) for p in PERSONAL_SUBDOMAINS):
        name = labels[0] if len(labels) >= 3 else ""
    else:
        if len(labels) >= 3 and labels[-2] in SECOND_LEVEL:
            labels = labels[:-1]  # janeroe.co.uk -> janeroe.co
        name = labels[-2] if len(labels) >= 2 else ""
    name = name.lower()
    if name in NOT_PERSONAL or name in S.NOT_HANDLES or not HANDLE.fullmatch(name) or name.isdigit():
        return None
    return name


def _searched(known: dict[str, Any]) -> set[str]:
    """Handles that are searched already: the known usernames, account-link handles and email local parts."""
    out = {S.norm_username(u) for u in known.get("usernames") or []}
    out |= {h.lower() for h in map(S.handle_from_url, known.get("profiles") or []) if h}
    out |= {str(e).split("@", 1)[0].lower() for e in known.get("emails") or [] if "@" in str(e)}
    return out


def guesses(data: dict[str, Any]) -> list[dict[str, str]]:
    """Likely usernames not searched yet, the best-founded first: ``{value, why, basis}``."""
    known = data.get("known") or {}
    skip = _searched(known)
    out: dict[str, dict[str, str]] = {}

    def add(value: str, why: str, basis: str) -> None:
        value = value.lower()
        if value in skip or value in out or not HANDLE.fullmatch(value) or value.isdigit():
            return
        out[value] = {"value": value, "why": why, "basis": basis}

    # 1. One handle on several accounts found but not confirmed or rejected yet.
    sites: dict[str, set[str]] = {}
    for cand in (data.get("candidates") or {}).values():
        if cand.get("kind") != "profile" or cand.get("status") != "open":
            continue
        handle = S.handle_from_url(str(cand.get("url") or cand.get("value") or ""))
        if handle:
            site = str(cand.get("platform") or _host(str(cand.get("url") or cand.get("value") or "")))
            sites.setdefault(handle.lower(), set()).add(site)
    for handle, where in sorted(sites.items(), key=lambda kv: -len(kv[1])):
        if len(where) >= 2:
            add(handle, f"Used by {len(where)} accounts found and not confirmed yet ({', '.join(sorted(where)[:4])})",
                "found")  # fmt: skip

    # 2. The name of their own website.
    for url in known.get("websites") or []:
        handle = website_handle(str(url))
        if handle:
            add(handle, f"The name of their website {_host(str(url))}", "website")

    # 3. Built from a name and the year of birth.
    year = known.get("birth_year") if isinstance(known.get("birth_year"), int) else None
    for name in (known.get("names") or [])[:3]:
        built = name_handles(str(name), year)
        picks = built[:6] if year else built[:3]
        for handle in picks:
            add(handle, f"Built from the name “{name}”" + (" and the year of birth" if year and str(year)[-2:]
                                                           in handle else ""), "name")  # fmt: skip
    return list(out.values())[:MAX_GUESSES]


def suggestion(item: dict[str, str]) -> dict[str, Any]:
    """One guess, as a suggestion to accept (and search) or dismiss."""
    sid = "s_" + hashlib.sha256(f"guess|usernames|{item['value']}".encode()).hexdigest()[:12]
    return {"id": sid, "field": "usernames", "label": S.SUGGESTION_LABELS["usernames"], "value": item["value"],
            "why": item["why"], "via": "guess", "from": item["basis"], "candidate": None, "status": "pending"}  # fmt: skip
