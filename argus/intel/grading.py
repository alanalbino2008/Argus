"""Grading findings the way intelligence reports do: how reliable the source is, and how credible the finding.

The Admiralty (NATO) system grades two things separately, because they are different questions:

* **source reliability**, A to F: how far the source has been right before. An official register is usually
  right; a breach dump often mixes people up or is stale; a profile says what its owner chose to say;
* **information credibility**, 1 to 6: how far this piece of information is borne out. Here the information is
  "this finding is the person's", and it is graded from the competing hypotheses
  (:mod:`argus.intel.hypotheses`): confirmed by independent evidence only the person would have, probably true,
  possibly true, doubtful, improbable, or not enough to judge.

A reliable source can carry an improbable claim (a register entry for a namesake: B5), and an unreliable one a
confirmed claim (a breach record backed by a known phone: D1). Grading them apart keeps that visible. The two
together make the code, such as **B2**.

Argus suggests a grade from the source and the evidence; the analyst can set their own, with a reason, and that
is what is reported. Nothing here reaches the network.
"""

from __future__ import annotations

from typing import Any

RELIABILITY = {
    "A": "Completely reliable",
    "B": "Usually reliable",
    "C": "Fairly reliable",
    "D": "Not usually reliable",
    "E": "Unreliable",
    "F": "Reliability cannot be judged",
}
CREDIBILITY = {
    "1": "Confirmed by other sources",
    "2": "Probably true",
    "3": "Possibly true",
    "4": "Doubtful",
    "5": "Improbable",
    "6": "Truth cannot be judged",
}
DOUBTFUL_SOURCES = ("D", "E")  # an analyst's evidence from these counts for one step less
MIN_WHY = 10

REGISTERS = {
    "professional_registers", "public_records", "companies_house", "opencorporates", "gleif", "sec_edgar", "sec_insiders", "political_donations", "patents_trademarks", "aircraft_owners", "app_publishers", "podcasts",
    "france_registry", "norway_registry", "finland_registry", "gazette_insolvency", "court_records",
    "sanctions_screen",
}  # fmt: skip
ARCHIVES = {"page_archive", "wayback", "archived_accounts", "profile_history", "site_history"}
ACCOUNTS = {"username_hunter", "github_hunter", "profile_enricher", "profile_viewer", "social_pages",
            "developer_footprint", "ownership_proofs", "wikidata_accounts", "git_identity", "code_hosts", "account_activity", "pgp_keyserver", "github_org"}  # fmt: skip
NEWS = {"news_mentions"}
SEARCHES = {"web_mentions", "person_dorks", "profile_snippets", "name_guesser", "reverse_image", "person_documents"}


class GradingError(ValueError):
    """An analyst's grade that can't be accepted."""


def source_reliability(cand: dict[str, Any]) -> tuple[str, str]:
    """The suggested reliability of where a finding came from: (letter, why)."""
    facts = cand.get("facts") or {}
    record = str(facts.get("record") or "")
    source = str(cand.get("source") or "")
    if record == "Data breach" or source == "hibp":
        return "D", "A data breach: records are often stale, mixed up between people or made up."
    if record == "Domain registration" or source == "domain_registrations":
        return "C", "A domain registration: the registrant's details are given by the registrant and seldom checked."
    if source == "people_data" or record.startswith("Commercial people data"):
        return "D", "A commercial data broker: compiled from many sources, often stale or mixed up between people."
    if source in REGISTERS or (cand.get("kind") == "record" and record and record != "document"):
        return "B", "An official register or public record: kept by an authority and usually right."
    if source in ARCHIVES:
        return "B", "An archived copy: a faithful record of what the page showed then, not of whether it was true."
    if source in NEWS:
        return "C", "A news report: edited, but names and details are sometimes wrong."
    if cand.get("kind") in ("profile", "username") or source in ACCOUNTS:
        return "C", "An account: says what its owner chose to say about themselves."
    if source in SEARCHES or cand.get("kind") == "page":
        return "D", "A web page found by searching: anyone can publish one, and few are checked."
    return "F", "Where it came from isn't known well enough to judge."


def origins(items: list[dict[str, Any]], data: dict[str, Any] | None = None) -> set[str]:
    """Where the strong evidence that it is theirs comes from, counting each independent source once.

    What the finding itself shows (a known email on it, a link to a confirmed account) is one origin, however many
    details it gives. So is anything self-reported: their own sites and accounts repeat their claim. Two profiles
    with the same biography are one claim, not two. An analyst's evidence from another publisher is its own origin;
    so is an analyst's evidence with no address (a call, a document seen)."""
    from argus.intel import leads

    out: set[str] = set()
    for e in items:
        if "same" not in e["supports"] or e["strength"] != "strong":
            continue
        if e["kind"] == "only_them":
            out.add("the finding")
        elif e["kind"] == "analyst":
            source = str(e.get("source") or "")
            if e.get("independent") is False:
                out.add("the finding")
            elif source.startswith(("http://", "https://")):
                independent = leads.independent_of(source, data) if data is not None else not leads.social(source)
                out.add(leads._host(source) if independent else "the finding")
            else:
                out.add(f"analyst {e.get('id') or e['what']}")
    return out


def credibility(weighed: dict[str, Any], data: dict[str, Any] | None = None) -> tuple[str, str]:
    """The suggested credibility of "this finding is the person's", from the competing hypotheses: (digit, why)."""
    items = weighed.get("evidence") or []
    if not items:
        return "6", "There is no evidence either way."
    leading = weighed.get("leading")
    sources = origins(items, data)
    against = [e for e in items if "same" in (e.get("weakens") or []) or e["kind"] == "data"]
    if leading == "same":
        if len(sources) >= 2 and not against:
            return "1", "Borne out by strong evidence from more than one independent source, and nothing against."
        if not against and any(e["strength"] == "strong" and "same" in e["supports"] for e in items):
            return "2", ("What only they would have points to them, but it all comes from one source: the finding "
                         "itself or their own pages. Another publisher bearing it out would confirm it.")  # fmt: skip
        return "2", "What only they would have points to them, and nothing strong points to someone else."
    if leading == "namesake":
        return "5", "Details that differ from theirs point to someone else with the same name."
    if against:
        return "4", "Can't be told from a namesake yet, and some evidence points against it."
    return "3", "Fits them, but nothing yet tells them from someone else with the same name."


def suggest(cand: dict[str, Any], data: dict[str, Any], person: str) -> dict[str, Any]:
    """Argus's grade for a finding, before the analyst's own."""
    from argus.intel import hypotheses as H

    letter, why_source = source_reliability(cand)
    digit, why_info = credibility(H.weigh(cand, data, person), data)
    return {"reliability": letter, "credibility": digit, "why_reliability": why_source, "why_credibility": why_info}


def grade(cand: dict[str, Any], data: dict[str, Any], person: str) -> dict[str, Any]:
    """The grade of a finding: the analyst's if they set one, else Argus's suggestion, with both kept."""
    suggested = suggest(cand, data, person)
    own = cand.get("grading") or {}
    letter = own.get("reliability") or suggested["reliability"]
    digit = own.get("credibility") or suggested["credibility"]
    return {
        "code": f"{letter}{digit}", "reliability": letter, "credibility": digit,
        "reliability_label": RELIABILITY[letter], "credibility_label": CREDIBILITY[digit],
        "set_by": own.get("by") or "Argus", "at": own.get("at"), "why": own.get("why") or "",
        "suggested": {**suggested, "code": f"{suggested['reliability']}{suggested['credibility']}"},
    }  # fmt: skip


def own_grade(reliability: str, credibility_: str, why: str, *, by: str, at: str) -> dict[str, Any]:
    """An analyst's grade, checked."""
    letter, digit = str(reliability or "").upper().strip(), str(credibility_ or "").strip()
    if letter not in RELIABILITY:
        raise GradingError("Source reliability: a letter from A to F")
    if digit not in CREDIBILITY:
        raise GradingError("Credibility: a number from 1 to 6")
    why = " ".join(str(why or "").split())[:500]
    if len(why) < MIN_WHY:
        raise GradingError(f"Say why, in at least {MIN_WHY} characters")
    return {"reliability": letter, "credibility": digit, "why": why, "by": by, "at": at}


def weaker(strength: str, reliability: str) -> str:
    """The strength an analyst's evidence counts for, given how reliable its source is."""
    if reliability not in DOUBTFUL_SOURCES:
        return strength
    return {"strong": "moderate", "moderate": "weak"}.get(strength, "weak")


def legend() -> str:
    """A one-line key to the codes, for reports."""
    return ("Source reliability: " + "; ".join(f"{k} {v.lower()}" for k, v in RELIABILITY.items())
            + ". Credibility that it is theirs: " + "; ".join(f"{k} {v.lower()}" for k, v in CREDIBILITY.items())
            + ".")  # fmt: skip
