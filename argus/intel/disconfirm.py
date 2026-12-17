"""Challenge a finding: look for the evidence that would show it is wrong.

Once an account (or an address, a number, a record) is thought to be someone's, it is easy to see only what
fits. A challenge does the opposite. For one finding it asks:

* **What does it rest on?** The reasons it was linked to the person, scored again *without* the finding
  itself among the known details, so it cannot vouch for itself. A finding that rests on a name alone, or a
  username alone, rests on something many people share.
* **What contradicts it?** Its town, year of birth, time zone, hours of activity, employer and name, against
  what is known and against every *other* confirmed finding.
* **Is its timeline possible?** An account dated before the platform existed is bad data. One opened when the
  person would have been a child is doubtful.
* **Do the records found from leads fit it?** A publication or grant a lead found is dated, and names where
  they were. Against a profile's own dated positions ("at Northline, 2015 to 2019"), a record placing them
  elsewhere then conflicts; and a publication from before they were old enough to write one is a namesake's.
* **How many others could it be?** Optionally, a web search counts other accounts on the same site under
  the same name ("namesakes"): the more there are, the less a name match means.
* **Was the same evidence judged not enough before?** A rejected finding with the same reasons is a sign the
  bar is not being applied evenly.

The answer is one of:

* ``contradicted``: something stated in the evidence conflicts with it. Resolve the conflict before relying on it.
* ``weak_basis``: nothing conflicts, but what links it to the person is thin.
* ``holds_up``: no conflict found and more than one independent reason links it.

Each answer lists what was checked and found nothing, too, and the tests that would settle the question.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from argus.core.dates import dmy
from argus.intel.names import similarity
from argus.intel.subjects import (
    _born_year,
    _minutes,
    activity_reasons,
    breach_reasons,
    cluster_reasons,
    key_of,
    score,
)

# When each platform opened to the public: an account dated earlier is wrong data.
LAUNCHED = {
    "facebook.com": 2004, "twitter.com": 2006, "x.com": 2006, "instagram.com": 2010, "linkedin.com": 2003,
    "github.com": 2008, "reddit.com": 2005, "youtube.com": 2005, "tiktok.com": 2016, "t.me": 2013,
    "telegram.me": 2013, "pinterest.com": 2010, "medium.com": 2012, "twitch.tv": 2011, "bsky.app": 2023,
    "threads.net": 2023, "keybase.io": 2014, "gitlab.com": 2011, "stackoverflow.com": 2008, "vk.com": 2006,
    "snapchat.com": 2011, "flickr.com": 2004, "tumblr.com": 2007, "soundcloud.com": 2008, "patreon.com": 2013,
}  # fmt: skip
MIN_ACCOUNT_AGE = 13  # most platforms' minimum age
MIN_WORK_AGE = 16  # younger than this on a publication or grant: a namesake, or the wrong year of birth
SPAN = re.compile(r"((?:19|20)\d{2})\s*(?:[-\u2013\u2014]|to|until)\s*((?:19|20)\d{2}|present|now|current|today)", re.I)
NAMESAKES_MANY = 3
KNOWN_FIELD = {"profile": "profiles", "username": "usernames", "email": "emails", "phone": "phones"}
NAME_ONLY = re.compile(r"^(the same name|showed the same name in an archived copy)\b")
USERNAME_ONLY = re.compile(r"^(the same username|uses the same handle|the same handle)\b")

TESTS = {
    "profile": [
        "Find a post or detail only the person could know (an event, a place, a colleague) and check the "
        "account states it, at the right time.",
        "Compare the profile picture with a photo known to be of them (Same profile picture, reverse image search).",
        "Check the account's earliest archived copy: was it the same person then, or renamed from someone else?",
    ],
    "username": [
        "Usernames are reused by different people: look for the same username on a site where it clearly "
        "belongs to someone else.",
        "Find a page where the username and a known detail (email, name, town) appear together.",
    ],
    "email": [
        "Check the breach records for the address: do they give the same name, town or year of birth?",
        "Look for the address on a page that also names the person.",
    ],
    "phone": [
        "Check who the number is registered to, or whether it is a shared or business line.",
        "Look for the number on a page that also names the person.",
    ],
    "record": [
        "Match the date of birth, address and occupation on the record, not the name alone.",
        "Check the record's own source (the register) for later changes or corrections.",
    ],
    "page": [
        "Read the passage that mentions them (Find the passage) and check it is about this person, not a "
        "namesake: the same town, employer or age.",
        "Trace what the page cites back to the original record (Trace citations).",
    ],
}
DEFAULT_TESTS = ["Find a second, independent source that ties it to a known detail."]


def _without(known: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any]:
    """The known details without the finding itself (a confirmed finding was added to them)."""
    field = KNOWN_FIELD.get(cand["kind"])
    if not field:
        return dict(known)
    own = key_of(field[:-1], cand["value"])
    return {**known, field: [v for v in known.get(field) or [] if key_of(field[:-1], v) != own]}


def _label(c: dict[str, Any]) -> str:
    return str(c.get("label") or c.get("value") or "")


def _town(c: dict[str, Any]) -> str:
    return str((c.get("facts") or {}).get("location") or "").split(",")[0].strip()


def _host(url: str) -> str:
    host = re.sub(r"^https?://", "", str(url or "")).split("/")[0].lower().removeprefix("www.").removeprefix("m.")
    return host


def _year(value: Any) -> int | None:
    match = re.match(r"(\d{4})", str(value or ""))
    return int(match.group(1)) if match else None


def basis(reasons: list[str]) -> str:
    """How much the reasons rest on: "none", "name" (a name alone), "username" (alone), or "independent"."""
    kinds = {r.split(" (")[0] for r in reasons}
    if not kinds:
        return "none"
    if all(NAME_ONLY.match(k) for k in kinds):
        return "name"
    if all(USERNAME_ONLY.match(k) for k in kinds):
        return "username"
    return "independent"


def _against_others(cand: dict[str, Any], others: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Conflicts with every other confirmed finding; and what was compared without conflict."""
    found: list[dict[str, Any]] = []
    checked: list[str] = []
    facts = cand.get("facts") or {}
    mine_town, mine_born = _town(cand), _born_year(facts.get("born"))
    zone = (facts.get("timezone") or {}).get("usual_offset") if isinstance(facts.get("timezone"), dict) else None
    towns = births = zones = 0
    for o in others:
        of = o.get("facts") or {}
        if mine_town and _town(o):
            towns += 1
            if mine_town.lower() != _town(o).lower():
                found.append({"check": "town", "detail": f"gives {mine_town}; {_label(o)} (confirmed) gives {_town(o)}",
                              "against": o["id"]})  # fmt: skip
        theirs = _born_year(of.get("born"))
        if mine_born and theirs:
            births += 1
            if abs(mine_born - theirs) > 1:
                found.append({"check": "year of birth", "detail": f"gives {mine_born}; {_label(o)} (confirmed) "
                                                                  f"gives {theirs}", "against": o["id"]})  # fmt: skip
        other_zone = (of.get("timezone") or {}).get("usual_offset") if isinstance(of.get("timezone"), dict) else None
        if zone and other_zone:
            zones += 1
            if abs(_minutes(zone) - _minutes(other_zone)) >= 180:
                found.append({"check": "time zone", "detail": f"works in UTC{zone}; {_label(o)} (confirmed) in "
                                                              f"UTC{other_zone}", "against": o["id"]})  # fmt: skip
    for what, n in (("town", towns), ("year of birth", births), ("time zone", zones)):
        if n:
            checked.append(f"{what}: compared with {n} other confirmed finding{'s' if n > 1 else ''}")
    return found, checked


def _timeline(cand: dict[str, Any], known: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    facts = cand.get("facts") or {}
    created = _year(facts.get("created_at"))
    found: list[dict[str, Any]] = []
    checked: list[str] = []
    if not created:
        return found, checked
    host = _host(cand.get("url") or cand["value"])
    launched = next((y for h, y in LAUNCHED.items() if host == h or host.endswith("." + h)), None)
    if launched:
        checked.append(f"account date against when {host} opened ({launched})")
        if created < launched:
            found.append({"check": "impossible date", "detail": f"the account is dated {dmy(facts['created_at'])}, "
                                                                f"before {host} opened in {launched}: the data is wrong"})  # fmt: skip
    born = known.get("birth_year")
    if born:
        checked.append("account date against the known year of birth")
        if created - int(born) < MIN_ACCOUNT_AGE:
            found.append({"check": "age", "detail": f"the account was opened in {created}, when someone born in "
                                                    f"{born} was about {created - int(born)}: younger than most "
                                                    f"platforms allow"})  # fmt: skip
    return found, checked


def _spans(cand: dict[str, Any]) -> list[tuple[str, int, int]]:
    """The dated positions a profile states: (organisation, from, to), "present" as this year."""
    from argus.intel.leads import AT_ORG

    facts = cand.get("facts") or {}
    out: list[tuple[str, int, int]] = []
    for key in ("positions", "headline", "experience"):
        value = facts.get(key)
        for text in value if isinstance(value, list) else [value]:
            if not isinstance(text, str):
                continue
            span = SPAN.search(text)
            if not span:
                continue
            at = AT_ORG.search(text)
            org = at.group(1) if at else re.split(r"[,(\u2013\u2014-]", text)[0].strip()
            end = span.group(2)
            out.append((org, int(span.group(1)), date.today().year if not end[0].isdigit() else int(end)))
    return [o for o in out if o[0]]


def _lead_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Dated records the leads found and that support them: where they were, and when."""
    out = []
    for key, r in ((data.get("leads") or {}).get("results") or {}).items():
        if not r.get("supported"):
            continue
        for d in r.get("dated") or []:
            year = _year(d.get("start") or d.get("year"))
            if year and d.get("org"):
                out.append({**d, "year": year, "from": key.split(":")[0], "initials": bool(r.get("initials"))})
    return out


def _against_leads(
    cand: dict[str, Any], data: dict[str, Any], known: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Records found from leads, against the finding: its dated positions, and the known year of birth."""
    from argus.intel.leads import _same_org

    records = _lead_records(data)
    if not records:
        return [], []
    found: list[dict[str, Any]] = []
    checked: list[str] = []
    labels = {k: _label(c) for k, c in (data.get("candidates") or {}).items()}
    born = known.get("birth_year")
    if born:
        mine = [r for r in records if r["from"] == cand["id"]]
        if mine:
            checked.append("the dates of records found from its leads, against the known year of birth")
        found.extend({"check": "record too early", "detail": f"its lead found {r['source']} placing them at "
                       f"{r['org']} in {r['year']}, when someone born in {born} was about {r['year'] - int(born)}: "
                       "a namesake's work, claimed on this profile, or the wrong year of birth"}
                      for r in mine if r["year"] - int(born) < MIN_WORK_AGE)  # fmt: skip
    spans = _spans(cand)
    if spans:
        checked.append(f"its dated positions against {len(records)} dated record{'s' if len(records) != 1 else ''} "
                       "found from leads")  # fmt: skip
        for r in records:
            during = [s for s in spans if s[1] <= r["year"] <= s[2]]
            if during and not any(_same_org(org, r["org"]) for org, _, _ in during):
                there = "; ".join(f"{org} ({a} to {b})" for org, a, b in during)
                whose = (
                    "its own lead"
                    if r["from"] == cand["id"]
                    else f"a lead from {labels.get(r['from'], 'another finding')}"
                )
                found.append({"check": "where they were", "detail": f"{whose} found {r['source']} placing them at "
                              f"{r['org']} in {r['year']}{' (initials only)' if r['initials'] else ''}; the profile "
                              f"says {there}. A second post, a namesake, or a wrong date: check which"})  # fmt: skip
    return found, checked


def _same_basis_rejected(cand: dict[str, Any], candidates: dict[str, dict[str, Any]], reasons: list[str]) -> list[str]:
    mine = {r.split(" (")[0] for r in reasons}
    if not mine:
        return []
    return [_label(c) for c in candidates.values() if c.get("status") == "rejected" and c["id"] != cand["id"]
            and c.get("agree") and {r.split(" (")[0] for r in c["agree"]} == mine][:5]  # fmt: skip


def challenge(cand: dict[str, Any], data: dict[str, Any], namesakes: dict[str, Any] | None = None) -> dict[str, Any]:
    """The case against a finding: what it rests on, what contradicts it, and how to settle it."""
    candidates = data.get("candidates") or {}
    known = _without(data.get("known") or {}, cand)
    # Scored as if it were still open, against the other confirmed findings only.
    others = {k: v for k, v in candidates.items() if k != cand["id"]}
    pretend = {**others, cand["id"]: {**cand, "status": "open"}}
    shared = cluster_reasons({"candidates": pretend}).get(cand["id"], [])
    same_hours, other_hours = activity_reasons(pretend)
    s = score(cand, known, extra=[*shared, *same_hours.get(cand["id"], []), *breach_reasons(cand)],
              against=other_hours.get(cand["id"]))  # fmt: skip
    against: list[dict[str, Any]] = [{"check": "known details", "detail": c} for c in s["conflict"]]
    checked: list[str] = ["the known details (scored without this finding)"]
    confirmed = [c for c in others.values() if c.get("status") == "confirmed"]
    found, compared = _against_others(cand, confirmed)
    against += found
    checked += compared
    found, compared = _timeline(cand, data.get("known") or {})
    against += found
    checked += compared
    found, compared = _against_leads(cand, data, data.get("known") or {})
    against += found
    checked += compared
    names = known.get("names") or []
    shown = str((cand.get("facts") or {}).get("display_name") or "")
    if cand["kind"] != "profile" and names and shown and len(shown.split()) >= 2:  # a profile's name: in score()
        checked.append("the name it shows")
        if max(similarity(shown, n, kind="person") for n in names) < 0.5:
            against.append({"check": "name", "detail": f"shows the name {shown}, not {names[0]}"})
    rests = basis(s["agree"])
    weak: list[str] = []
    if rests == "none":
        weak.append("Nothing ties it to the person except the search that found it.")
    elif rests == "name":
        weak.append("It rests on the name alone, and many people share a name.")
    elif rests == "username":
        weak.append("It rests on the username alone, and different people use the same username.")
    if (cand.get("facts") or {}).get("guessed"):
        weak.append("It was found by guessing (a likely address or handle), not seen next to the person.")
    if namesakes is not None:
        checked.append(f"other accounts under the same name ({namesakes['query']})")
        if namesakes["count"] >= NAMESAKES_MANY:
            # Many namesakes make a name match meaningless; with other reasons they are only a caution.
            weak.append(f"{namesakes['count']} other results for the same name on the same site: "
                        + ("a name match there means little." if rests in ("name", "none")
                           else "make sure the other reasons single this one out."))  # fmt: skip
    rejected = _same_basis_rejected(cand, candidates, s["agree"])
    if rejected:
        weak.append(f"The same reasons were judged not enough for {', '.join(rejected)} (marked not theirs).")
    if against:
        verdict = "contradicted"
        summary = f"{len(against)} thing{'s' if len(against) > 1 else ''} in the evidence conflict{'s' if len(against) == 1 else ''} with it."
    elif weak:
        verdict = "weak_basis"
        summary = "Nothing conflicts with it, but what links it to the person is thin."
    else:
        verdict = "holds_up"
        summary = f"No conflict found, and {len(s['agree'])} reasons link it to the person."
    return {
        "candidate": cand["id"], "label": _label(cand), "status": cand.get("status"), "verdict": verdict,
        "summary": summary, "rests_on": s["agree"], "basis": rests, "against": against, "weak": weak,
        "checked": checked, "namesakes": namesakes, "tests": TESTS.get(cand["kind"], DEFAULT_TESTS),
        "score_without_it": s["score"],
    }  # fmt: skip


def namesake_query(cand: dict[str, Any], known: dict[str, Any]) -> str | None:
    """The web search counting other accounts on the same site under the person's name (profiles only)."""
    names = known.get("names") or []
    host = _host(cand.get("url") or "")
    if cand["kind"] != "profile" or not names or not host or "." not in host:
        return None
    return f'site:{host} "{names[0]}"'


def namesakes(query: str, results: list[dict[str, Any]], cand: dict[str, Any]) -> dict[str, Any]:
    """The other accounts the search found (not the finding itself)."""
    own = re.sub(r"^https?://(www\.)?", "", str(cand.get("url") or "")).rstrip("/").lower()
    others = [
        r for r in results if re.sub(r"^https?://(www\.)?", "", str(r.get("url") or "")).rstrip("/").lower() != own
    ]
    return {"query": query, "count": len(others),
            "examples": [{"url": r["url"], "title": r.get("title") or ""} for r in others[:5]]}  # fmt: skip


VERDICT_TEXT = {"contradicted": "Contradicted", "weak_basis": "Weak basis", "holds_up": "Holds up"}


def as_note(result: dict[str, Any], subject: str, today: date) -> tuple[str, str]:
    title = f"Challenge: {result['label']} as {subject}'s: {VERDICT_TEXT[result['verdict']]}"[:300]
    lines = [result["summary"], "", f"Checked on {dmy(today)}. It rests on: "
             + ("; ".join(result["rests_on"]) or "nothing beyond the search that found it") + "."]  # fmt: skip
    if result["against"]:
        lines += ["", "Against it:", *(f"- {a['check']}: {a['detail']}" for a in result["against"])]
    if result["weak"]:
        lines += ["", "Weaknesses:", *(f"- {w}" for w in result["weak"])]
    if result.get("namesakes") and result["namesakes"]["examples"]:
        lines += ["", f"Other results for the name ({result['namesakes']['query']}):",
                  *(f"- {x['title'] or x['url']}: {x['url']}" for x in result["namesakes"]["examples"])]  # fmt: skip
    lines += ["", "Checked:", *(f"- {c}" for c in result["checked"]), "", "Tests that would settle it:",
              *(f"- {t}" for t in result["tests"])]  # fmt: skip
    return title, "\n".join(lines)[:6000]
