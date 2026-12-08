"""The next check, ranked by what it could resolve.

A finding can't yet be told apart from a namesake's. Many checks are possible, but they differ in what they can
settle. A record giving a year of birth can settle it either way: the same year links it to the person, a
different year to someone else. Another biography repeating the same announcement adds details a namesake
could share, so whatever it says, the conclusion stays where it is. Fetching documents can cost money and time,
so the analyst should choose before anything is fetched.

For each finding in question, every check that could tell the person from a namesake is listed with:

* **the record**: where to look (a register entry, a dated filing, the account's own page...);
* **its outcomes**: what the record could show, and what each would mean (supports "theirs" or "a namesake",
  and how strongly);
* **what each outcome would lead to**: the outcome is added to the evidence as it stands, and the leading
  possibility worked out again (:func:`argus.intel.hypotheses.leading_of`), so "settles it", "overturns it"
  and "leaves it unresolved" are worked out, not guessed;
* **its value**: *settles it either way* (outcomes lead to opposite conclusions), *can move it one way* (one
  outcome changes the conclusion), or *adds little* (no outcome would);
* **its cost**: free, one page, one web search, a paid lookup, or a document that may cost to obtain.

Checks are ranked by value, then cost. Nothing is run here: each check says which tool runs it, and the analyst
records what it showed as evidence for the hypotheses.
"""

from __future__ import annotations

from typing import Any

from argus.intel import hypotheses as H

COST = {
    "free": (0, "Free: nothing is fetched"),
    "page": (1, "Preserves and reads one page"),
    "search": (1, "One web search"),
    "lookup": (2, "A paid lookup (credits or a provider key)"),
    "document": (3, "A document to obtain, which some registries charge for"),
}
VALUE = {
    "decisive": (0, "Settles it either way"),
    "one_way": (1, "Can move it one way"),
    "little": (2, "Adds little"),
}
LEADS = {"same": "theirs", "namesake": "a namesake's", "unresolved": "unresolved"}
MAX_QUESTIONS = 15
MAX_BEST = 10


def _outcome(text: str, supports: str | None, strength: str = "moderate") -> dict[str, Any]:
    return {"if": text, "supports": supports, "strength": strength}


def _catalogue(cand: dict[str, Any], known: dict[str, Any], result: dict[str, Any]) -> list[dict[str, Any]]:
    """The checks that could tell the person from a namesake, for what is still missing."""
    person = result["person"]
    facts = cand.get("facts") or {}
    url = cand.get("url") if str(cand.get("url") or "").startswith(("https://", "http://")) else None
    shared = [e["what"].split(" (")[0] for e in result["evidence"] if e["kind"] == "both"]
    out: list[dict[str, Any]] = []
    for m in result["missing"]:
        key = m.get("key")
        if key == "birth_year":
            born = known.get("birth_year")
            out.append({"key": key, "title": "Their year of birth on a record", "cost": "document",
                        "record": "A register entry giving a date of birth (company officer records give the month "
                                  "and year), a CV, or a dated post giving an age.",
                        "outcomes": [_outcome(f"it gives {born}, or a year either side", "same", "moderate"),
                                     _outcome("it gives another year", "namesake", "strong"),
                                     _outcome("it gives no year", None)], "action": None})  # fmt: skip
        elif key == "contact":
            out.append({"key": key, "title": "A contact detail on the finding", "cost": "page" if url else "free",
                        "record": "The account's or page's own contact details, bio and website.",
                        "outcomes": [_outcome("it shows one of the known emails or phone numbers", "same", "strong"),
                                     _outcome("it shows a different one", "namesake", "moderate"),
                                     _outcome("it shows none", None)],
                        "action": {"kind": "read", "url": url} if url else None})  # fmt: skip
        elif key == "role":
            act = m.get("action") or {}
            out.append({"key": key, "title": f"Who held the role at {act.get('organisation')}, on a dated record",
                        "cost": "document",
                        "record": "A signed filing, an annual report, minutes or an archived staff page from the "
                                  "time, naming the role-holder. Check coverage says which years the sources reach.",
                        "outcomes": [_outcome(f"it names one {person} there, in the finding's role", "same", "strong"),
                                     _outcome(f"it names a different {person} there, or someone else in the role",
                                              "namesake", "strong"),
                                     _outcome("it doesn't name the role-holder", None)],
                        "action": {"kind": "coverage", **act}})  # fmt: skip
        elif key == "photo":
            picture = facts.get("avatar_url") or facts.get("avatar") or facts.get("photo_url")
            out.append({"key": key, "title": "The profile picture against a known photo",
                        "cost": "lookup" if picture else "free",
                        "record": "A known photo of them; a reverse image search shows where else the picture is used.",
                        "outcomes": [_outcome("the same person, or the same picture used on their accounts", "same", "strong"),
                                     _outcome("someone else, or a picture used by another person", "namesake", "strong"),
                                     _outcome("no clear face or picture", None)],
                        "action": {"kind": "image_search", "url": picture} if picture else None})  # fmt: skip
        elif key == "links":
            out.append({"key": key, "title": "Links to and from their other accounts", "cost": "page" if url else "free",
                        "record": "Its bio, website and pinned posts; the links on the accounts marked theirs.",
                        "outcomes": [_outcome("it links to an account marked theirs, or one links to it", "same", "strong"),
                                     _outcome("it links to someone else's accounts", "namesake", "moderate"),
                                     _outcome("no links either way", None)],
                        "action": {"kind": "read", "url": url} if url else None})  # fmt: skip
        elif key == "middle_name":
            out.append({"key": key, "title": "The full name on a record", "cost": "document",
                        "record": "A register entry, filing or document giving the full name or initials.",
                        "outcomes": [_outcome("the same middle name or initial", "same", "moderate"),
                                     _outcome("a different middle name", "namesake", "strong"),
                                     _outcome("no middle name given", None)], "action": None})  # fmt: skip
    if shared:  # the check that looks useful but isn't: more of what a namesake could share
        out.append({"key": "another_mention", "title": "Another article or biography naming them", "cost": "search",
                    "record": f"A news story, profile or biography naming {person} with {', '.join(shared[:3])}.",
                    "outcomes": [_outcome("it repeats the same details, or the same announcement", None),
                                 _outcome("it names them with the same employer and town", None)],
                    "action": None,
                    "note": "It would add details a namesake could share, and copies of one announcement are not "
                            "independent sources."})  # fmt: skip
    if cand["kind"] == "profile" and not isinstance((cand.get("challenge") or {}).get("namesakes"), int):
        out.append({"key": "namesakes", "title": "Count accounts under the same name on the site", "cost": "search",
                    "record": "One web search of the site for the name (Challenge, with namesakes counted).",
                    "outcomes": [_outcome("three or more others", "namesake", "weak"),
                                 _outcome("none or one other", "same", "weak")],
                    "action": {"kind": "challenge"}})  # fmt: skip
    return out


def _effect(now: str, then: str) -> str:
    if then == now:
        return "keeps it unresolved" if now == "unresolved" else f"confirms it: {LEADS[now]}"
    if then == "unresolved":
        return f"unsettles it: from {LEADS[now]} to unresolved"
    return f"settles it: {LEADS[then]}" if now == "unresolved" else f"overturns it: {LEADS[then]}"


def assess(check: dict[str, Any], items: list[dict[str, Any]], now: str) -> dict[str, Any]:
    """What each outcome of a check would lead to, and so what the check is worth."""
    leads = []
    for o in check["outcomes"]:
        if o["supports"] is None:
            o.update(leads_to=now, effect="changes nothing")
            continue
        other = [h for h in ("same", "namesake") if h != o["supports"]]
        then = H.leading_of([*items, {"kind": "outcome", "supports": [o["supports"]], "weakens": other,
                                      "strength": o["strength"], "what": o["if"]}])  # fmt: skip
        o.update(leads_to=then, effect=_effect(now, then))
        leads.append((o, then))
    reached = {then for _, then in leads}
    moves = [(o, then) for o, then in leads if then != now]
    if {"same", "namesake"} <= reached or (now != "unresolved" and moves and len(reached) > 1):
        level = "decisive"
        explain = "Either answer decides it: " + "; ".join(f"if {o['if']}, {o['effect']}" for o, _ in leads
                                                            if o["leads_to"] != "unresolved" or now != "unresolved") + "."  # fmt: skip
    elif moves:
        level = "one_way"
        o, _ = moves[0]
        rest = [x["if"] for x in check["outcomes"] if x is not o]
        explain = f"Only one answer moves it: if {o['if']}, {o['effect']}. " + (
            f"If {' or '.join(rest)}, it stays {LEADS[now]}." if rest else "")  # fmt: skip
    else:
        level = "little"
        explain = check.get("note") or f"No answer it could give would change the conclusion ({LEADS[now]})."
    rank, label = VALUE[level]
    cost_rank, cost_label = COST[check["cost"]]
    return {**check, "value": {"level": level, "label": label, "explain": explain, "rank": rank},
            "cost": {"level": check["cost"], "label": cost_label, "rank": cost_rank}}  # fmt: skip


def rank(cand: dict[str, Any], data: dict[str, Any], result: dict[str, Any]) -> list[dict[str, Any]]:
    """Every check for a finding, the most it could resolve first, then the cheapest."""
    known = data.get("known") or {}
    checks = [assess(c, result["evidence"], result["leading"]) for c in _catalogue(cand, known, result)]
    return sorted(checks, key=lambda c: (c["value"]["rank"], c["cost"]["rank"]))


def questions(data: dict[str, Any], person: str) -> dict[str, Any]:
    """The findings still in question for a person, each with its checks ranked; and the best checks overall.

    In question: marked theirs but not shown to be theirs (the most consequential), or still to review. A finding
    marked not theirs is settled."""
    open_ = []
    for cand in (data.get("candidates") or {}).values():
        if cand.get("status") == "rejected":
            continue
        result = H.weigh(cand, data, person)
        if cand.get("status") == "confirmed" and result["leading"] == "same":
            continue
        open_.append((cand, result))
    open_.sort(key=lambda x: (x[0].get("status") != "confirmed", -(x[0].get("score") or 0)))
    out = []
    for cand, result in open_[:MAX_QUESTIONS]:
        checks = rank(cand, data, result)
        out.append({"candidate": cand["id"], "label": result["label"], "status": cand.get("status"),
                    "leading": result["leading"], "why": result["why"],
                    "question": f"Is {result['label']} {person}'s?", "checks": checks})  # fmt: skip
    best = sorted(((q, c) for q in out for c in q["checks"] if c["value"]["level"] != "little"),
                  key=lambda x: (x[1]["value"]["rank"], x[0]["status"] != "confirmed", x[1]["cost"]["rank"]))  # fmt: skip
    return {"person": person, "questions": out, "open": len(open_),
            "best": [{"candidate": q["candidate"], "label": q["label"], "status": q["status"], **c}
                     for q, c in best[:MAX_BEST]]}  # fmt: skip
