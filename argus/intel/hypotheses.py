"""Competing identity hypotheses: is a finding the person's, a namesake's, or can't it be told yet?

A finding that shares a person's name, town and employer looks like theirs. But another person with the same
name could work at the same place in the same town. Shared details like these fit both. Marking the finding
theirs or not theirs too early hides that. So each finding is weighed against three possibilities, kept side by
side:

* **same person**: the finding is the person's;
* **namesake**: it belongs to someone else with the same name (the analyst can describe who, if known);
* **unresolved**: the evidence can't tell them apart yet.

Each piece of evidence is sorted by what it can tell apart:

* **fits both**: the name, the town, the employer, a school, the time zone, a similar bio. A namesake in the same
  place could share them, so they support neither hypothesis over the other. Many of these and nothing else is
  the "unresolved" case;
* **only the person**: a known email or phone shown on it, a link to or from a confirmed account, the same
  profile photo. A namesake would not have them, so they support "same person" and weaken "namesake";
* **someone else**: a different year of birth, town, time zone or name, or other hours of activity. They
  support "namesake" and weaken "same person".

The analyst can add evidence of their own (a register entry, a conversation, a document), saying which
possibility it supports and how strongly.

What is still missing is said plainly: the details the person is known by that the finding doesn't show, each
with how it would settle it. When the finding shares the employer, the distinction is often who held which role
there on a date, and a coverage check (``argus/intel/coverage.py``) asks exactly that.

This builds on :func:`argus.intel.disconfirm.challenge` (the reasons, scored with the finding taken out of the
known details, and what contradicts it). Nothing here reaches the network.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from argus.core.dates import dmy
from argus.intel import disconfirm, grading

HYPOTHESES = ("same", "namesake", "unresolved")
WEIGHT = {"strong": 3, "moderate": 2, "weak": 1}
MAX_EVIDENCE = 30
LEAD = 3  # the weight of distinguishing evidence a hypothesis needs, more than the other, to lead

# What each kind of reason can tell apart: (fits both, only the person), with its strength.
SHARED = (  # a namesake in the same place could share these
    ("the same name", "weak"), ("showed the same name in an archived copy", "weak"), ("the same place", "weak"),
    ("mentions the known town", "weak"), ("names the known employer", "weak"), ("works in the same time zone", "weak"),
    ("names a known school", "weak"), ("names a known past employer", "weak"), ("similar bios", "weak"),
    ("posts at the same hours", "weak"), ("the same username", "weak"), ("uses the same handle", "weak"),
    ("the same handle", "weak"),
)  # fmt: skip
ONLY_THEM = (  # a namesake would not have these
    ("shows a known email address", "strong"), ("shows a known phone number", "strong"),
    ("the other profile links to this one", "strong"), ("this profile links to the other one", "strong"),
    ("the same profile photo", "moderate"), ("uses the same picture", "moderate"), ("born about the same year", "moderate"),
    ("shares ", "moderate"), ("both link to", "moderate"),
)  # fmt: skip
AGAINST = (  # someone else's details: (pattern in the conflict, what it is, strength); None: the data is wrong
    (r"born in|year of birth", "a different year of birth", "strong"),
    (r"different names|^name\b|shows the name", "a different name", "moderate"),
    (r"different places|^town\b|gives .* confirmed\) gives", "a different town", "moderate"),
    (r"works in UTC|time zone", "a different time zone", "moderate"),
    (r"other hours", "other hours of activity", "weak"),
    (r"^age\b|younger than most platforms allow", "an account opened too young for the person", "weak"),
    (r"impossible date|before .* opened", None, "weak"),
)  # fmt: skip


class EvidenceError(ValueError):
    """Evidence that can't be added as given; the message says why."""


def _kind(reason: str) -> tuple[str, str]:
    """How a reason for a finding tells the person from a namesake: ("both"|"them", strength)."""
    for prefix, strength in ONLY_THEM:
        if reason.startswith(prefix):
            return "them", strength
    for prefix, strength in SHARED:
        if reason.startswith(prefix):
            return "both", strength
    return "both", "weak"  # anything else: assume a namesake could share it


def _against(item: dict[str, Any]) -> tuple[str | None, str]:
    text = f"{item.get('check', '')}: {item.get('detail', '')}" if item.get("check") != "known details" else str(
        item.get("detail", ""))  # fmt: skip
    for pattern, what, strength in AGAINST:
        if re.search(pattern, text, re.I):
            return what, strength
    return "a detail that conflicts", "moderate"


def evidence(cand: dict[str, Any], data: dict[str, Any]) -> list[dict[str, Any]]:
    """Every piece of evidence about a finding, each with the possibilities it supports and weakens."""
    stored = cand.get("challenge") or {}
    count = stored.get("namesakes")
    namesakes = {"query": "", "count": count, "examples": []} if isinstance(count, int) else None
    ch = disconfirm.challenge(cand, data, namesakes)
    out: list[dict[str, Any]] = []
    for reason in ch["rests_on"]:
        kind, strength = _kind(reason)
        if kind == "them":
            out.append({"what": reason, "kind": "only_them", "strength": strength, "from": "the evidence",
                        "supports": ["same"], "weakens": ["namesake", "unresolved"]})  # fmt: skip
        else:
            out.append({"what": reason, "kind": "both", "strength": strength, "from": "the evidence",
                        "supports": ["unresolved"], "weakens": [], "fits": ["same", "namesake"]})  # fmt: skip
    for item in ch["against"]:
        what, strength = _against(item)
        detail = str(item.get("detail") or "")
        if what is None:  # wrong data: it says nothing about who it is
            out.append({"what": f"{item['check']}: {detail}", "kind": "data", "strength": strength,
                        "from": "the evidence", "supports": ["unresolved"], "weakens": []})  # fmt: skip
        else:
            out.append({"what": f"{what}: {detail}", "kind": "someone_else", "strength": strength,
                        "from": "the evidence", "supports": ["namesake"], "weakens": ["same"]})  # fmt: skip
    if isinstance(count, int) and count >= disconfirm.NAMESAKES_MANY:
        out.append({"what": f"{count} other accounts under the same name on the same site", "kind": "both",
                    "strength": "weak", "from": "a namesake count", "supports": ["namesake", "unresolved"],
                    "weakens": []})  # fmt: skip
    for e in (cand.get("hypotheses") or {}).get("evidence") or []:
        other = [h for h in ("same", "namesake") if h != e["supports"]]
        reliability = e.get("reliability") or ""
        out.append({"what": e["text"], "kind": "analyst", "strength": grading.weaker(e["strength"], reliability),
                    "from": f"{e['by']}, {dmy(e['at'])}", "supports": [e["supports"]],
                    "weakens": other if e["supports"] != "unresolved" else [],
                    "id": e["id"], "source": e.get("source") or "", "reliability": reliability,
                    "independent": e.get("independent")})  # fmt: skip
    return out


def _total(items: list[dict[str, Any]], hypothesis: str) -> int:
    return sum(WEIGHT[e["strength"]] for e in items if hypothesis in e["supports"] and e["kind"] != "both")


def _title(cand: dict[str, Any]) -> str:
    facts = cand.get("facts") or {}
    for key in ("title", "headline", "position", "role", "job_title"):
        if facts.get(key):
            return str(facts[key])[:100]
    positions = facts.get("positions") or []
    return str(positions[0])[:100] if positions else ""


def leading_of(items: list[dict[str, Any]]) -> str:
    """Which possibility leads: one side's distinguishing evidence must outweigh the other's by ``LEAD``."""
    same, namesake = _total(items, "same"), _total(items, "namesake")
    if same >= LEAD and same - namesake >= LEAD:
        return "same"
    if namesake >= LEAD and namesake - same >= LEAD:
        return "namesake"
    return "unresolved"


def distinctions(cand: dict[str, Any], known: dict[str, Any], items: list[dict[str, Any]],
                 person: str) -> list[dict[str, Any]]:  # fmt: skip
    """What would tell the person from a namesake, and isn't in the evidence yet: the most telling first."""
    facts = cand.get("facts") or {}
    have = " ".join(e["what"] for e in items).lower()
    out: list[dict[str, Any]] = []
    born = known.get("birth_year")
    if born and "born" not in have and not (facts.get("born") or facts.get("birth_year")):
        out.append({"key": "birth_year", "what": "Year of birth", "why": f"{person} was born in {born}; the finding gives no year.",
                    "how": "A register entry, a CV, or a dated post giving an age. A different year points to a "
                           "namesake."})  # fmt: skip
    if (known.get("emails") or known.get("phones")) and "known email" not in have and "known phone" not in have:
        out.append({"key": "contact", "what": "A contact detail",
                    "why": "None of the known email addresses or phone numbers appears on it.",
                    "how": "A contact page, a bio or a breach record of the account. A known one ties it to them; "
                           "a different one points to someone else."})  # fmt: skip
    employer = str(known.get("employer") or "").strip()
    if employer and "employer" in have:
        title = _title(cand)
        out.append({"key": "role", "what": f"Who held which role at {employer}, and when",
                    "why": f"Two people with the same name can work at {employer}. "
                           + (f"The finding gives the role “{title}”." if title else "The finding gives no role."),
                    "how": "A dated record naming the role-holder: a register, minutes, a staff page in the archive. "
                           "Check coverage asks who held the role in a given year.",
                    "action": {"kind": "coverage", "role": title.split(",")[0].split(" at ")[0][:60] if title else "",
                               "organisation": employer}})  # fmt: skip
    if cand["kind"] == "profile" and "photo" not in have and "picture" not in have:
        out.append({"key": "photo", "what": "The profile picture", "why": "It hasn't been matched with a known photo of them.",
                    "how": "Compare the picture with a known photo, or search for where else it appears."})  # fmt: skip
    if cand["kind"] == "profile" and "links to" not in have:
        out.append({"key": "links", "what": "Links to their other accounts",
                    "why": "It doesn't link to, and isn't linked from, an account marked theirs.",
                    "how": "Its bio, website and pinned posts; their confirmed accounts' links."})  # fmt: skip
    names = [str(n) for n in known.get("names") or []]
    shown = str(facts.get("display_name") or "")
    full = next((n for n in names if len(n.split()) >= 3), "")
    if full and shown and len(shown.split()) < 3:
        out.append({"key": "middle_name", "what": "The middle name", "why": f"Known as {full}; the finding shows only {shown}.",
                    "how": "A record giving the full name or initials."})  # fmt: skip
    return out


def weigh(cand: dict[str, Any], data: dict[str, Any], person: str) -> dict[str, Any]:
    """The three possibilities for a finding, the evidence for and against each, which leads, and what would
    settle it."""
    items = evidence(cand, data)
    other = str((cand.get("hypotheses") or {}).get("other") or "")
    same, namesake = _total(items, "same"), _total(items, "namesake")
    shared = [e for e in items if e["kind"] == "both"]
    leading = leading_of(items)
    if leading == "same":
        why = "What only they would have links it to them, and nothing strong points to someone else."
    elif leading == "namesake":
        why = "Details that differ from theirs point to someone else with the same name."
    else:
        if same >= LEAD and namesake >= LEAD:
            why = ("Strong evidence points both ways: one side is wrong, or two people's details are mixed in it. "
                   "Settle the conflict before deciding.")  # fmt: skip
        elif shared and not same and not namesake:
            names = ", ".join(e["what"].split(" (")[0] for e in shared[:4])
            why = (f"What it shares ({names}) would fit a namesake just as well: nothing yet tells "
                   f"{other or 'another person with the same name'} from {person}.")  # fmt: skip
        else:
            why = "The evidence is too thin either way."
    labels = {"same": f"It is {person}'s", "namesake": f"It is {other}'s" if other else "A namesake's: someone else "
              "with the same name", "unresolved": "Can't tell yet"}  # fmt: skip
    hypotheses = []
    for h in HYPOTHESES:
        support = [e["what"] for e in items if h in e["supports"]]
        against = [e["what"] for e in items if h in e["weakens"]]
        weakened = sum(WEIGHT[e["strength"]] for e in items if h in e["weakens"])
        standing = "leading" if h == leading else "weakened" if weakened >= LEAD else "open"
        fits = [e["what"] for e in items if h in (e.get("fits") or [])]  # consistent with it; doesn't single it out
        hypotheses.append(
            {"key": h, "label": labels[h], "standing": standing, "for": support, "fits": fits, "against": against}
        )
    known = disconfirm._without(data.get("known") or {}, cand)
    return {"candidate": cand["id"], "label": disconfirm._label(cand), "status": cand.get("status"), "person": person,
            "other": other, "leading": leading, "why": why, "weights": {"same": same, "namesake": namesake},
            "hypotheses": hypotheses, "evidence": items, "missing": distinctions(cand, known, items, person)}  # fmt: skip


def new_evidence(text: str, supports: str, strength: str, source: str, *, by: str, at: str, eid: str,
                 reliability: str = "", independent: bool | None = None) -> dict[str, Any]:  # fmt: skip
    """An analyst's own piece of evidence for one of the possibilities."""
    text = " ".join(str(text or "").split())[:500]
    if len(text) < 3:
        raise EvidenceError("Say what the evidence is")
    if supports not in HYPOTHESES:
        raise EvidenceError("Say which possibility it supports: same, namesake or unresolved")
    if strength not in WEIGHT:
        raise EvidenceError("Strength: strong, moderate or weak")
    source = str(source or "").strip()[:2000]
    if source and not re.match(r"^(https?://\S+|it_[\w-]+|ev_[\w-]+)$", source):
        raise EvidenceError("Source: a web address, or an item or evidence id in the case")
    reliability = str(reliability or "").upper().strip()
    if reliability and reliability not in grading.RELIABILITY:
        raise EvidenceError("Source reliability: a letter from A to F, or none")
    out: dict[str, Any] = {"id": eid, "text": text, "supports": supports, "strength": strength, "source": source,
                           "by": by, "at": at}  # fmt: skip
    if reliability:
        out["reliability"] = reliability  # D or E: it counts for one step less
    if independent is not None:
        out["independent"] = independent  # False: self-reported, the same source as the finding
    return out


LEADING_TEXT = {"same": "Same person", "namesake": "A namesake", "unresolved": "Unresolved"}


def as_note(result: dict[str, Any], today: date) -> tuple[str, str]:
    title = f"Hypotheses: {result['label']} as {result['person']}'s: {LEADING_TEXT[result['leading']]}"[:300]
    lines = [f"Weighed on {dmy(today)}. Leading: {LEADING_TEXT[result['leading']]}. {result['why']}", ""]
    for h in result["hypotheses"]:
        lines.append(f"{h['label']} ({h['standing']}):")
        lines += [f"  + {x}" for x in h["for"]] or ["  + nothing that singles it out"]
        lines += [f"  = {x} (fits, but would fit the other too)" for x in h["fits"]]
        lines += [f"  - {x}" for x in h["against"]]
    if result.get("checks"):
        lines += ["", "Next checks, by what they could resolve:"]
        lines += [
            f"- {c['title']} ({c['value']['label']}; {c['cost']['label']}): {c['value']['explain']}"
            for c in result["checks"]
        ]
    elif result["missing"]:
        lines += ["", "What would tell them apart:"]
        lines += [f"- {m['what']}: {m['why']} {m['how']}" for m in result["missing"]]
    return title, "\n".join(lines)[:8000]
