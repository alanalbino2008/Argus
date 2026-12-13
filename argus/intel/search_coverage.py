"""What has been searched for a person, what it found, and what is missing.

For each known detail: whether it has been searched with the sources that can run here (and since the last
change to what it depends on), how many sources that is, and what it turned up (candidates found from it, and
how many are marked theirs). For each kind of detail not yet known: what knowing it would add, in sources. Then
questions that help the person or the client remember details that are easy to forget: the first email address,
a school address, gaming and forum handles, earlier names, old phone numbers.

Read only: nothing here searches anything.
"""

from __future__ import annotations

from typing import Any

from argus.intel import subjects as S

# Every kind of detail, how it is used, and what is said when it is missing.
SEARCHED = {
    "name": (
        "names",
        "Full name",
        "Company officers in the UK, France and ~140 registers, US insider filings, political donations, patents, aircraft, apps published, podcasts, court and "
        "insolvency records, news, documents, social pages",
    ),
    "username": ("usernames", "Username", "Accounts on hundreds of sites, code, developer profiles, old accounts"),
    "email": ("emails", "Email address", "Accounts it opened, breaches, PGP keys, domains it registered, mentions"),
    "phone": ("phones", "Phone number", "The carrier and country, and pages that mention the number"),
    "profile": ("profiles", "Account link", "The account's own details, its history and archived copies"),
    "website": ("websites", "Website", "Who registered it, what it links to, its history and hosting"),
    "wallet": (
        "wallets",
        "Wallet address",
        "Balance, history, largest counterparties, sanctions, other addresses of the same wallet",
    ),
    "photo": ("photo_urls", "Profile picture", "Reverse image search for other accounts using the same picture"),
}
BACKGROUND = {
    "city": ("Town or city", "Searched with the name and usernames, and used to score what is found"),
    "employer": ("Employer", "Searched with the name, and used to score what is found"),
    "schools": ("Schools and universities", "Searched with the name, one at a time, and used to score what is found"),
    "past_employers": ("Past employers", "Searched with the name, one at a time, and used to score what is found"),
    "birth_year": ("Year of birth", "Rules out namesakes: records of someone born in another year"),
    "photo_hash": ("A known photo", "Recognises the same picture on an account found"),
}

# Questions that help remember details people forget they have. ``field`` is where an answer goes.
PROMPTS: list[dict[str, str]] = [
    {"id": "first_email", "field": "emails", "question": "The first email address they had",
     "hint": "From school or the early 2000s: Hotmail, Yahoo, AOL, or an internet provider's address. Old addresses "
             "open old accounts and old breaches.", "placeholder": "jdoe1984@hotmail.com"},
    {"id": "school_email", "field": "emails", "question": "A school, university or work email address",
     "hint": "Addresses ending .ac.uk, .edu or at an employer's domain are often on papers, lists and registrations.",
     "placeholder": "j.doe@leeds.ac.uk"},
    {"id": "gaming", "field": "usernames", "question": "Names they use in games and on forums",
     "hint": "Xbox, PlayStation, Steam, Discord, Reddit, Twitch, or a forum about a hobby. People keep these for "
             "years and reuse them.", "placeholder": "darkstar84"},
    {"id": "old_handles", "field": "usernames", "question": "Handles from accounts they no longer use",
     "hint": "MySpace, Bebo, MSN, Skype, ICQ, an old blog. Archives still hold many of them.",
     "placeholder": "jane_d_xx"},
    {"id": "other_names", "field": "names", "question": "Earlier names, a maiden name, or a name they go by",
     "hint": "Records before a marriage or a name change are under the earlier name. A nickname or a shortened "
             "first name (Jim for James) is often what friends and accounts use.", "placeholder": "Jane Smith"},
    {"id": "old_phones", "field": "phones", "question": "Phone numbers they had before",
     "hint": "Including from another country, or a work number. Numbers stay on listings and adverts for years.",
     "placeholder": "+44 7700 900123"},
    {"id": "own_site", "field": "websites", "question": "A website or blog of theirs, even an old one",
     "hint": "A portfolio, a small business, a wedding site. Who registered it can lead to addresses.",
     "placeholder": "janedoe.dev"},
    {"id": "past_jobs", "field": "past_employers", "question": "Where they worked before",
     "hint": "Staff pages, press releases and papers name people with their employer at the time.",
     "placeholder": "Acme Ltd"},
    {"id": "schools", "field": "schools", "question": "Schools, colleges and universities they went to",
     "hint": "Alumni lists, yearbooks, sports results and graduation lists.", "placeholder": "University of Leeds"},
    {"id": "birth_year", "field": "birth_year", "question": "The year they were born",
     "hint": "Only used to rule namesakes out, never searched on its own.", "placeholder": "1984"},
]  # fmt: skip
SINGLE = {"birth_year"}  # one value: asked only while unknown


def _sources(kind: str, available: set[str] | None) -> tuple[int, int]:
    mods = S.SEARCHES[kind]["modules"]
    return sum(1 for m in mods if available is None or m in available), len(mods)


def coverage(data: dict[str, Any], available: set[str] | None) -> dict[str, Any]:
    known = data.get("known") or {}
    done = S.searched_keys(data)
    cands = list((data.get("candidates") or {}).values())
    found: dict[str, list[dict[str, Any]]] = {}
    for c in cands:
        for key in {
            S.key_of(f["kind"], str(f["value"])) for f in c.get("found_from") or [] if f.get("kind") in S.SEARCHES
        }:
            found.setdefault(key, []).append(c)

    details = []
    for search in S.searches(known, set(), available):
        kind = search["kind"]
        here, total = _sources(kind, available)
        hits = found.get(search["key"], [])
        ever = any(k.split("#", 1)[0] == search["key"] for k in done)
        state = "current" if search["done"] in done else ("stale" if ever else "never")
        details.append({
            "kind": kind, "label": SEARCHED[kind][1], "value": search["value"], "origin": search["origin"],
            "state": state, "sources": here, "sources_total": total,
            "found": len(hits), "theirs": sum(1 for c in hits if c.get("status") == "confirmed"),
            "open": sum(1 for c in hits if c.get("status") == "open"),
        })  # fmt: skip

    missing = []
    for kind, (field, label, what) in SEARCHED.items():
        if known.get(field):
            continue
        here, total = _sources(kind, available)
        missing.append({"field": field, "label": label, "kind": kind, "sources": here, "sources_total": total,
                        "adds": what})  # fmt: skip
    background = []
    for field, (label, use) in BACKGROUND.items():
        value = known.get(field)
        background.append({"field": field, "label": label, "use": use, "known": bool(value),
                           "values": ([] if not value else ["(fingerprint)"] if field == "photo_hash"
                                      else [str(v) for v in value] if isinstance(value, list) else [str(value)])})  # fmt: skip

    prompts = [p for p in PROMPTS if not (p["field"] in SINGLE and known.get(p["field"]))]
    never = sum(1 for d in details if d["state"] != "current")
    return {
        "details": details, "missing": missing, "background": background, "prompts": prompts,
        "summary": {"details": len(details), "to_search": never, "with_results": sum(1 for d in details if d["found"]),
                    "missing": len(missing)},
        "unavailable": sorted({m for k in S.SEARCHES for m in S.SEARCHES[k]["modules"]
                               if available is not None and m not in available}),
    }  # fmt: skip


def add_answers(known: dict[str, Any], answers: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """``known`` with the answers to the prompts added (to be cleaned by the caller). Returns what was new."""
    fields = {p["field"] for p in PROMPTS}
    out = {k: (list(v) if isinstance(v, list) else v) for k, v in known.items()}
    added: list[dict[str, str]] = []
    for a in answers:
        field, value = str(a.get("field") or ""), str(a.get("value") or "").strip()
        if field not in fields or not value:
            continue
        if field in SINGLE:
            if not out.get(field):
                out[field] = value
                added.append({"field": field, "value": value})
        elif not S._known_has(out, field, value):
            out[field] = [*(out.get(field) or []), value]
            added.append({"field": field, "value": value})
    return out, added
