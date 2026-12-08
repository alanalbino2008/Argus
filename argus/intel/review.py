"""A second analyst's review, before a consequential finding is relied on.

One analyst marking a finding as the person's is a single judgement. When that judgement matters (it gives a
way to reach the person, other searches were made from it, or the evidence doesn't yet show it is theirs), a
second analyst reviews it before the case relies on it:

* **who reviews**: anyone with analyst access except whoever marked it theirs. Argus enforces this: the same
  account can't confirm and review a finding;
* **blind first**: the reviewer sees the finding and its evidence, and gives their own verdict (theirs, not
  theirs, or can't tell) with their reasons, before the first analyst's reasons are shown. They judge the
  evidence, not the colleague;
* **disagreement**: if the second analyst doesn't agree, the finding is disputed. A third analyst (neither of
  the first two) settles it, or the first analyst withdraws it. A disputed finding is not relied on;
* **changed since**: a review covers the evidence as it stood. When the evidence changes afterwards (new
  evidence, a challenge), the review says so.

Which findings are consequential, with the reasons, is worked out when the finding is marked theirs
(:func:`consequential`). Anyone can also ask for a review of any finding marked theirs.

The states: ``pending`` (awaiting a second analyst), ``agreed`` (the second analyst agrees), ``disputed`` (they
don't: awaiting a third), ``upheld`` (a third analyst agrees with the first) and ``overturned`` (they don't).
Only a finding not needing review, ``agreed`` or ``upheld`` is relied on in the case report.

Nothing here reaches the network.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from argus.intel import disconfirm
from argus.intel import hypotheses as H

VERDICTS = {
    "theirs": "It is theirs",
    "not_theirs": "It is not theirs",
    "cannot_tell": "Can't tell from the evidence",
}
STATES = {
    "pending": "Awaiting a second analyst",
    "agreed": "Agreed by a second analyst",
    "disputed": "Disputed: awaiting a third analyst",
    "upheld": "Upheld by a third analyst",
    "overturned": "Overturned on review",
}
RELIED = {"agreed", "upheld"}
OPEN = {"pending", "disputed"}
MIN_REASONS = 10
MAX_REASONS = 1000
MAX_HISTORY = 5
CONTACT_KINDS = {"email", "phone"}


class ReviewError(ValueError):
    """The review can't be recorded; ``status`` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.status = status


def ref(key_id: str) -> str:
    """Who someone is, for telling reviewers apart, without storing their key or account id."""
    return hashlib.sha256(f"argus-review|{key_id}".encode()).hexdigest()[:16]


def consequential(cand: dict[str, Any], data: dict[str, Any], person: str) -> list[dict[str, str]]:
    """Why relying on this finding matters, each reason with its key. Empty: an ordinary finding."""
    out: list[dict[str, str]] = []
    if cand.get("kind") in CONTACT_KINDS:
        out.append({"key": "contact", "why": "It is a way to reach the person: getting it wrong would contact "
                                              "someone else."})  # fmt: skip
    if cand.get("introduced_field"):
        out.append({"key": "searched_from", "why": "It was added to the known details, and new searches are made "
                                                    "from it: a mistake here spreads to what they find."})  # fmt: skip
    if cand.get("conflict"):
        out.append({"key": "conflict", "why": "Something in it contradicts what is known: "
                                              + "; ".join(str(x) for x in cand["conflict"][:3]) + "."})  # fmt: skip
    namesakes = (cand.get("challenge") or {}).get("namesakes")
    if isinstance(namesakes, int) and namesakes >= disconfirm.NAMESAKES_MANY:
        out.append({"key": "namesakes", "why": f"The challenge found {namesakes} other accounts under the same name."})
    leading = H.weigh(cand, data, person)["leading"]
    if leading != "same":
        out.append({"key": "not_shown", "why": "The evidence doesn't show it is theirs: "
                                               + ("it points to a namesake." if leading == "namesake" else
                                                  "nothing yet tells them from a namesake.")})  # fmt: skip
    return out


def revision(cand: dict[str, Any]) -> str:
    """A fingerprint of the evidence a review covers: the finding's details, reasons, conflicts, the challenge
    and the analysts' own evidence."""
    h = cand.get("hypotheses") or {}
    ch = cand.get("challenge") or {}
    basis = {
        "value": cand.get("value"), "facts": cand.get("facts") or {}, "agree": cand.get("agree") or [],
        "conflict": cand.get("conflict") or [], "evidence": sorted(e.get("id", "") for e in h.get("evidence") or []),
        "challenge": [ch.get("rests_on"), ch.get("against"), ch.get("namesakes")],
    }  # fmt: skip
    return hashlib.sha256(json.dumps(basis, sort_keys=True, default=str).encode()).hexdigest()[:16]


def open_review(cand: dict[str, Any], reasons: list[dict[str, str]], *, by: str, at: str,
                asked: bool = False) -> dict[str, Any]:  # fmt: skip
    """A review awaiting a second analyst. The previous review of the finding, if any, is kept in history."""
    history = list((cand.get("review") or {}).get("history") or [])
    old = cand.get("review")
    if old and old.get("state"):
        history.append({k: v for k, v in old.items() if k != "history"})
    return {"state": "pending", "reasons": reasons, "asked_by": by, "asked_at": at, "asked": asked,
            "revision": revision(cand), "reviews": [], "history": history[-MAX_HISTORY:]}  # fmt: skip


def start(cand: dict[str, Any], data: dict[str, Any], person: str, *, by: str, at: str,
          review_all: bool = False) -> dict[str, Any] | None:  # fmt: skip
    """On marking a finding theirs: a pending review if it is consequential (or every finding is reviewed)."""
    reasons = consequential(cand, data, person)
    if not reasons and review_all:
        reasons = [{"key": "policy", "why": "Every finding marked theirs for this person is reviewed."}]
    if not reasons:
        return None
    return open_review(cand, reasons, by=by, at=at)


def ask(cand: dict[str, Any], note: str, *, by: str, at: str) -> dict[str, Any]:
    """An analyst asks for a second review of a finding marked theirs."""
    if cand.get("status") != "confirmed":
        raise ReviewError("Only a finding marked theirs is reviewed.")
    state = (cand.get("review") or {}).get("state")
    if state in OPEN:
        raise ReviewError("A review of it is already under way.")
    why = f"{by} asked for a review" + (f": {note}" if note else ".")
    return open_review(cand, [{"key": "asked", "why": why}], by=by, at=at, asked=True)


def _confirmer(cand: dict[str, Any], who: str, name: str) -> bool:
    if cand.get("decided_ref"):
        return cand["decided_ref"] == who
    return name == cand.get("decided_by")  # marked theirs before 1.166.0: only the name was kept


def can_review(cand: dict[str, Any], who: str, name: str) -> tuple[bool, str]:
    """Whether this analyst may review the finding now, and if not, why not."""
    review = cand.get("review") or {}
    if cand.get("status") != "confirmed":
        return False, "Only a finding marked theirs is reviewed."
    if review.get("state") not in OPEN:
        return False, "No review is awaited." if not review else f"The review is settled: {STATES[review['state']]}."
    if _confirmer(cand, who, name):
        return False, "You marked it theirs: a second analyst has to review it."
    if any(r["ref"] == who for r in review.get("reviews") or []):
        return False, "You have already reviewed it: a third analyst settles a dispute."
    return True, ""


def record(cand: dict[str, Any], verdict: str, reasons: str, *, who: str, name: str, at: str) -> dict[str, Any]:
    """Record a reviewer's verdict and move the review on. Returns the review."""
    if verdict not in VERDICTS:
        raise ReviewError(f"The verdict is one of: {', '.join(VERDICTS)}.", 422)
    reasons = " ".join(str(reasons or "").split())
    if len(reasons) < MIN_REASONS:
        raise ReviewError("Say why, in a sentence: what in the evidence decided it.", 422)
    ok, why = can_review(cand, who, name)
    if not ok:
        raise ReviewError(why, 403 if "marked it theirs" in why or "already reviewed" in why else 409)
    review = cand["review"]
    review["reviews"].append({"ref": who, "by": name, "verdict": verdict, "reasons": reasons[:MAX_REASONS],
                              "at": at, "revision": revision(cand),
                              "round": "second" if review["state"] == "pending" else "third"})  # fmt: skip
    if review["state"] == "pending":
        review["state"] = "agreed" if verdict == "theirs" else "disputed"
    else:
        review["state"] = "upheld" if verdict == "theirs" else "overturned"
    review["settled_at"] = at if review["state"] not in OPEN else None
    return review


def relied_on(cand: dict[str, Any]) -> bool:
    """Whether the case relies on a finding marked theirs: no review was needed, or the review agreed."""
    if cand.get("status") != "confirmed":
        return False
    state = (cand.get("review") or {}).get("state")
    return state is None or state in RELIED


def changed(cand: dict[str, Any]) -> bool:
    """Whether the evidence changed after the last verdict (or after the review was asked for)."""
    review = cand.get("review") or {}
    if not review:
        return False
    last = (review.get("reviews") or [{}])[-1].get("revision") or review.get("revision")
    return bool(last) and last != revision(cand)


def packet(cand: dict[str, Any], data: dict[str, Any], person: str, *, who: str, name: str,
           allowed: bool = True) -> dict[str, Any]:  # fmt: skip
    """What a reviewer sees. Blind until they have given their verdict: the finding and its evidence, without
    the first analyst's note or the other reviewers' verdicts. ``allowed``: the caller has analyst access."""
    review = cand.get("review") or {}
    ok, why = can_review(cand, who, name)
    if ok and not allowed:
        ok, why = False, "Reviewing needs analyst access."
    weighed = H.weigh(cand, data, person)
    facts = cand.get("facts") or {}
    out: dict[str, Any] = {
        "candidate": cand["id"], "person": person, "label": cand.get("label"), "kind": cand.get("kind"),
        "platform": cand.get("platform"), "url": cand.get("url"), "value": cand.get("value"),
        "score": cand.get("score"), "verdict": cand.get("verdict"),
        "facts": {k: facts[k] for k in ("display_name", "location", "company", "headline", "bio", "created")
                  if facts.get(k)},
        "agree": cand.get("agree") or [], "conflict": cand.get("conflict") or [],
        "challenge": {k: (cand.get("challenge") or {}).get(k) for k in ("rests_on", "against", "namesakes")},
        "hypotheses": {"leading": weighed["leading"], "why": weighed["why"], "hypotheses": weighed["hypotheses"],
                       "missing": [m["what"] for m in weighed["missing"]]},
        "state": review.get("state"), "state_label": STATES.get(review.get("state") or "", "Not reviewed"),
        "reasons": review.get("reasons") or [], "can_review": ok, "why_not": why,
        "blind": ok, "changed": changed(cand), "verdicts": VERDICTS,
    }  # fmt: skip
    if not ok:  # they marked it, have reviewed it, or the review is settled: everything is shown
        out["first"] = {"by": cand.get("decided_by"), "at": cand.get("decided_at"), "note": cand.get("note") or ""}
        out["reviews"] = [{k: r[k] for k in ("by", "verdict", "reasons", "at", "round")}
                          for r in review.get("reviews") or []]  # fmt: skip
    return out


def summary(cand: dict[str, Any]) -> dict[str, Any] | None:
    """The review as shown next to a finding and in reports, without who's who."""
    review = cand.get("review")
    if not review:
        return None
    return {
        "state": review["state"], "state_label": STATES[review["state"]],
        "reasons": [r["why"] for r in review["reasons"]],
        "reviews": [{k: r[k] for k in ("by", "verdict", "reasons", "at", "round")} for r in review["reviews"]],
        "changed": changed(cand), "relied_on": relied_on(cand),
    }  # fmt: skip


def as_note(cand: dict[str, Any], person: str, review: dict[str, Any]) -> tuple[str, str]:
    """A case note recording a verdict."""
    last = review["reviews"][-1]
    title = f"{'Second' if last['round'] == 'second' else 'Third'} review: {cand.get('label')}"[:300]
    lines = [
        f"Finding: {cand.get('label')} ({cand.get('url') or cand.get('value')}), marked {person}'s by "
        f"{cand.get('decided_by')}.",
        f"Verdict of {last['by']}: {VERDICTS[last['verdict']]}. {last['reasons']}",
        f"Review now: {STATES[review['state']]}.",
        "Why it was reviewed: " + " ".join(r["why"] for r in review["reasons"]),
    ]
    if review["state"] == "disputed":
        lines.append("Until a third analyst settles it, or the finding is withdrawn, the case doesn't rely on it.")
    if review["state"] == "overturned":
        lines.append("The case doesn't rely on it. Withdraw the attribution to take it out of the known details.")
    return title, "\n".join(lines)
