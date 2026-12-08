"""Re-checking findings already marked as the person's: are they still what was confirmed?

A finding is confirmed as it was on the day. Accounts get deleted, renamed, or handed to someone else; pages are
edited. A confirmation that quietly goes stale is worse than none, because the case still relies on it. So each
finding marked theirs is read again and compared with what was confirmed:

* **an account Argus can read** (GitHub, GitLab, Reddit, Mastodon, Bluesky... through
  :mod:`argus.intel.account_watch`): field by field against the details seen when it was confirmed. The name,
  the profile picture, the website, the public email and the linked accounts are what identify its owner; a
  change to any of them is **material**. A new bio, town or employer is noted but doesn't by itself question
  whose account it is;
* **any other page**: its text against the copy preserved in the case. Mostly different text, or the person's
  name no longer on it, is material;
* **gone**: not found twice in a row (once could be a site refusing automated requests). The preserved copy is
  then what remains; without one, nothing shows what it said.

A material change reopens the finding's second review (:mod:`argus.intel.review`), with the change as the
reason: someone looks again before the case keeps relying on it.

Checks go out through the case's route. Nothing here decides anything: it reports what changed.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

from argus.core.http import HttpClient
from argus.evidence.capture import visible_text
from argus.intel import account_watch as W
from argus.intel import review as R
from argus.intel.subjects import handle_from_url

MATERIAL = {"display_name", "avatar_hash", "links", "website", "public_email"}
SIMILAR = 0.6  # below this share of the preserved text's passages still on the page, the page has changed
SHINGLE = 5
MAX_FINDINGS = 25
MAX_HISTORY = 20
STATES = {
    "unchanged": "Unchanged",
    "changed": "Changed since confirmed",
    "missing": "Not found (checked again next time)",
    "gone": "Gone",
    "unknown": "Couldn't be checked",
}


def checkable(cand: dict[str, Any]) -> bool:
    return (cand.get("status") == "confirmed" and not cand.get("confirmed_from_known")
            and str(cand.get("url") or "").startswith(("https://", "http://")))  # fmt: skip


def baseline(cand: dict[str, Any]) -> dict[str, Any]:
    """What the finding showed when it was confirmed (kept from the first re-check on)."""
    kept = (cand.get("recheck") or {}).get("baseline")
    if kept is not None:
        return dict(kept)
    facts = cand.get("facts") or {}
    return W.snapshot_of({**facts, "avatar_hash": cand.get("avatar_hash") or facts.get("avatar_hash")})


def profile_changes(base: dict[str, Any], now: dict[str, Any]) -> list[dict[str, Any]]:
    """What differs, only for what was seen when it was confirmed (a field never read can't have changed)."""
    out = []
    for change in W.diff(base, now):
        if change["before"] in (None, "", []):
            continue
        out.append({**change, "material": change["field"] in MATERIAL, "text": W.describe(change)})
    return out


def _shingles(text: str) -> set[str]:
    words = re.findall(r"\w+", text.casefold())
    return {" ".join(words[i : i + SHINGLE]) for i in range(max(1, len(words) - SHINGLE + 1))} if words else set()


def page_changes(before: str, now: str, names: list[str]) -> dict[str, Any]:
    """How much of the preserved text is still on the page, and whether it still names the person."""
    old = _shingles(before)
    kept = len(old & _shingles(now)) / len(old) if old else None
    fold_before, fold_now = before.casefold(), now.casefold()
    dropped = [n for n in names if n.casefold() in fold_before and n.casefold() not in fold_now]
    changes = []
    if kept is not None and kept < SIMILAR:
        changes.append({"field": "text", "material": True,
                        "text": f"Mostly different text: {round(kept * 100)}% of the preserved page is still on it"})  # fmt: skip
    if dropped:
        changes.append({"field": "name", "material": True, "text": f"No longer names {', '.join(dropped)}"})
    return {"kept": None if kept is None else round(kept, 2), "changes": changes}


def platform_for(cand: dict[str, Any], platforms: list[Any]) -> tuple[str, str] | None:
    """The platform Argus can read the account on, and its handle."""
    handle = handle_from_url(str(cand.get("url")))
    if not handle:
        return None
    named = str(cand.get("platform") or "")
    if named in W.READERS:
        return named, handle
    host = (urlsplit(str(cand["url"])).hostname or "").removeprefix("www.")
    for p in platforms:
        if named.casefold() == p.name.casefold():
            return p.name, handle
        try:
            address = p.profile_url(handle)
        except (KeyError, ValueError, IndexError, AttributeError):  # an entry without a usable profile address
            address = ""
        if address and (urlsplit(address).hostname or "").removeprefix("www.") == host:
            return p.name, handle
    return None


PageReader = Callable[[HttpClient, str], Awaitable[tuple[int, str]]]


async def read_page(http: HttpClient, url: str) -> tuple[int, str]:
    """The page's status and visible text."""
    async with http.get(url) as resp:
        if resp.status != 200:
            return resp.status, ""
        body = await resp.text(errors="replace")
    return 200, visible_text(body)[1]


def _missing(cand: dict[str, Any], at: str, how: str) -> dict[str, Any]:
    before = (cand.get("recheck") or {}).get("state")
    state = "gone" if before in ("missing", "gone") else "missing"
    return {"state": state, "how": how, "material": False, "changes": [], "at": at}


async def check(http: HttpClient, cand: dict[str, Any], *, preserved: str | None, names: list[str],
                platforms: list[Any], at: str, page_reader: PageReader = read_page) -> dict[str, Any]:  # fmt: skip
    """Read the finding again and say what changed."""
    account = platform_for(cand, platforms) if cand.get("kind") == "profile" else None
    if account:
        obs = await W.observe(http, *account)
        if obs.exists is False:
            return _missing(cand, at, "account")
        if obs.exists and obs.facts:
            changes = profile_changes(baseline(cand), obs.facts)
            return {"state": "changed" if changes else "unchanged", "how": "account", "changes": changes,
                    "material": any(c["material"] for c in changes), "at": at, "now": obs.facts}  # fmt: skip
        if obs.exists and preserved is None:
            return {"state": "unchanged", "how": "exists", "changes": [], "material": False, "at": at,
                    "detail": f"The account still exists on {account[0]}; its details can't be read"}  # fmt: skip
        if obs.exists is None and preserved is None:
            return {"state": "unknown", "how": "account", "changes": [], "material": False, "at": at,
                    "detail": obs.error}  # fmt: skip
    try:
        status, text = await page_reader(http, str(cand["url"]))
    except Exception as exc:  # noqa: BLE001 - an unreachable page is reported, not raised
        return {"state": "unknown", "how": "page", "changes": [], "material": False, "at": at,
                "detail": f"The page could not be reached ({type(exc).__name__})"}  # fmt: skip
    if status in (404, 410):
        return _missing(cand, at, "page")
    if status != 200:
        return {"state": "unknown", "how": "page", "changes": [], "material": False, "at": at,
                "detail": f"The site answered {status}"}  # fmt: skip
    if preserved is None:
        return {"state": "unchanged", "how": "page", "changes": [], "material": False, "at": at,
                "detail": "The page is there; no preserved copy to compare it with"}  # fmt: skip
    found = page_changes(preserved, text, names)
    seen = hashlib.sha256(text.encode()).hexdigest()[:16]
    again = (cand.get("recheck") or {}).get("text_sha") == seen  # the same text as last time: already reported
    return {"state": "changed" if found["changes"] else "unchanged", "how": "page", "changes": found["changes"],
            "material": bool(found["changes"]) and not again, "kept": found["kept"], "at": at,
            "text_sha": seen}  # fmt: skip


def apply(cand: dict[str, Any], result: dict[str, Any]) -> bool:
    """Keep the result on the finding; a material change reopens its second review. True if it did."""
    previous = cand.get("recheck") or {}
    history = list(previous.get("history") or [])
    new_change = bool(result["changes"]) and (result["how"] == "account" or result["material"])
    if new_change or (result["state"] == "gone" and previous.get("state") != "gone"):
        history.append({"at": result["at"], "state": result["state"],
                        "changes": [c["text"] for c in result["changes"]]})  # fmt: skip
    # What is compared next time: what was seen now. A change is reported once (and kept in the history); the
    # review it reopens covers the finding as it is now.
    base = result.get("now") or baseline(cand)
    cand["recheck"] = {k: v for k, v in result.items() if k != "now"} | {
        "baseline": base, "first_at": previous.get("first_at") or result["at"],
        "label": STATES[result["state"]], "history": history[-MAX_HISTORY:],
    }  # fmt: skip
    if not result.get("material"):
        return False
    why = f"Re-checked {result['at'][:10]}: " + "; ".join(c["text"] for c in result["changes"] if c["material"]) + "."
    reason = {"key": "recheck", "why": why}
    review = cand.get("review") or {}
    if review.get("state") in R.OPEN:
        if reason not in review["reasons"]:
            review["reasons"].append(reason)
        return False
    cand["review"] = R.open_review(cand, [reason], by="Argus", at=result["at"])
    return True
