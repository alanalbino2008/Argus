"""Is the case ready to rely on? One check before a report goes out or the case is closed.

The last releases each answer one question about a finding: what was searched and the gap
(:mod:`argus.intel.coverage`), whether it is the person's or a namesake's (:mod:`argus.intel.hypotheses`), and
whether a second analyst agrees (:mod:`argus.intel.review`). This puts the answers together for the whole case,
so nothing is relied on by accident:

**Must be cleared** (the case relies on something it shouldn't):

* a consequential finding still awaiting a second analyst;
* a finding disputed or overturned on review but still marked theirs;
* evidence whose fingerprints no longer match (a file changed, the custody record was altered).

**Worth knowing** (the case can rely on it, but a reader should know):

* a finding marked theirs whose page was never preserved: if it changes or goes, nothing shows what it said;
* a finding whose evidence changed after it was reviewed;
* a finding marked theirs that the evidence doesn't show to be theirs, and that no one has reviewed (marked
  before reviews existed);
* a coverage check that left a gap, or a source that didn't answer;
* likely candidates still to review.

Each item says what to do and which tool does it. A case is **ready** when nothing must be cleared. Closing a
case that isn't ready needs a recorded reason, and the report states the result either way.

Nothing here reaches the network.
"""

from __future__ import annotations

from typing import Any

from argus.intel import grading as G
from argus.intel import hypotheses as H
from argus.intel import review as R

BLOCKING = "blocking"
WARNING = "warning"
MIN_OVERRIDE = 10


def _issue(key: str, severity: str, text: str, fix: str, **where: Any) -> dict[str, Any]:
    return {"key": key, "severity": severity, "text": text, "fix": fix, **where}


def _preserved(cand: dict[str, Any], captures: list[dict[str, Any]]) -> bool:
    ids = {c["id"] for c in captures}
    capture = cand.get("capture") or {}
    if capture.get("status") == "done" and capture.get("evidence_id") in ids:
        return True
    url = str(cand.get("url") or "").rstrip("/")
    return any(str(c.get("url") or "").rstrip("/") == url for c in captures)


def _findings(person: dict[str, Any], captures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    data = person["data"]
    out = []
    for cand in (data.get("candidates") or {}).values():
        if cand.get("status") != "confirmed" or cand.get("confirmed_from_known"):
            continue  # typed in as known, not an attribution
        where = {"subject": person["id"], "person": person["name"], "candidate": cand["id"],
                 "label": cand.get("label"), "url": cand.get("url")}  # fmt: skip
        review = cand.get("review") or {}
        state = review.get("state")
        if state == "pending":
            out.append(_issue("review_pending", BLOCKING,
                              f"{cand.get('label')} is marked {person['name']}'s but awaits a second analyst: "
                              + " ".join(r["why"] for r in review.get("reasons") or []),
                              "Another analyst reviews it (Second reviews).", action="review", **where))  # fmt: skip
        elif state in ("disputed", "overturned"):
            text = ("a reviewer disagreed, and a third analyst hasn't settled it" if state == "disputed"
                    else "it was overturned on review")  # fmt: skip
            out.append(_issue("review_" + state, BLOCKING,
                              f"{cand.get('label')} is still marked {person['name']}'s, but {text}.",
                              "A third analyst settles it, or the analyst who marked it withdraws the attribution."
                              if state == "disputed" else "Withdraw the attribution.",
                              action="review", **where))  # fmt: skip
        elif state and R.changed(cand):
            out.append(_issue("changed_since_review", WARNING,
                              f"The evidence about {cand.get('label')} changed after it was reviewed.",
                              "Ask for a new review if the change matters.", action="review", **where))  # fmt: skip
        if not state:
            leading = H.weigh(cand, data, person["name"])["leading"]
            if leading != "same":
                out.append(_issue("not_shown", WARNING,
                                  f"The evidence doesn't show {cand.get('label')} is {person['name']}'s "
                                  + ("(it points to a namesake)" if leading == "namesake" else
                                     "(nothing yet tells them from a namesake)")
                                  + ", and no second analyst has reviewed it.",
                                  "Weigh it (Same person?) and ask for a review.", action="review", **where))  # fmt: skip
        own = cand.get("grading") or {}
        if own.get("credibility") in ("4", "5", "6"):
            code = f"{own.get('reliability')}{own['credibility']}"
            out.append(_issue("graded_doubtful", WARNING,
                              f"{cand.get('label')} is marked {person['name']}'s, but {own.get('by')} graded it {code}: "
                              f"{G.CREDIBILITY[own['credibility']].lower()} that it is theirs ({own.get('why')}).",
                              "Withdraw the attribution, or find what bears it out and grade it again.",
                              action="grade", **where))  # fmt: skip
        recheck = cand.get("recheck") or {}
        if recheck.get("state") == "gone":
            kept = _preserved(cand, captures)
            out.append(_issue("gone", WARNING,
                              f"{cand.get('label')} was gone when re-checked on {str(recheck.get('at'))[:10]}: "
                              + ("the preserved copy is what remains." if kept else
                                 "it was never preserved, so nothing in the case shows what it said."),
                              "Rely on the preserved copy." if kept else
                              "Look for an archived copy (Page history) and capture it.",
                              action=None if kept else "history", **where))  # fmt: skip
            continue  # nothing left to capture
        if str(cand.get("url") or "").startswith(("https://", "http://")) and not _preserved(cand, captures):
            failed = (cand.get("capture") or {}).get("status") == "failed"
            out.append(_issue("not_preserved", WARNING,
                              f"The page of {cand.get('label')} was never preserved"
                              + (" (the capture failed)" if failed else "")
                              + ": if it changes or goes, nothing in the case shows what it said.",
                              "Capture the page into the case.", action="capture", **where))  # fmt: skip
    likely = sum(1 for c in (data.get("candidates") or {}).values()
                 if c.get("status") == "open" and c.get("verdict") == "likely")  # fmt: skip
    if likely:
        out.append(_issue("likely_open", WARNING,
                          f"{likely} likely candidate{'s' if likely != 1 else ''} for {person['name']} still to "
                          "review.", "Mark each theirs or not theirs in the People tab.", action="people",
                          subject=person["id"], person=person["name"]))  # fmt: skip
    return out


def _coverage(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in items:
        cov = (item.get("data") or {}).get("coverage")
        if item.get("kind") != "note" or not isinstance(cov, dict):
            continue
        who = f"{cov.get('role')} of {cov.get('organisation')} in {cov.get('period')}"
        if cov.get("gap"):
            out.append(_issue("coverage_gap", WARNING, f"Coverage of {who}: {cov['gap'].get('summary')}",
                              "A gap is not a negative finding: look where the coverage check suggests.",
                              action="coverage", item=item["id"]))  # fmt: skip
        silent = [s.get("name") for s in cov.get("sources") or [] if s.get("status") == "failed"]
        if silent:
            out.append(_issue("source_failed", WARNING,
                              f"Coverage of {who}: {', '.join(str(s) for s in silent)} didn't answer.",
                              "Run the coverage check again.", action="coverage", item=item["id"]))  # fmt: skip
    return out


def _evidence(captures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in captures:
        integrity = c.get("integrity") or {}
        if integrity and not integrity.get("intact", True):
            out.append(_issue("evidence_altered", BLOCKING,
                              f"Evidence {c.get('title') or c['id']}: " + "; ".join(integrity.get("problems") or []),
                              "Find out what changed it; capture the source again if it can be.",
                              action="evidence", evidence=c["id"]))  # fmt: skip
    return out


def assess(people: list[dict[str, Any]], items: list[dict[str, Any]], captures: list[dict[str, Any]],
           at: str) -> dict[str, Any]:  # fmt: skip
    """The case's readiness. ``people``: each with ``id``, ``name`` and its stored ``data``; ``captures``: each
    with its ``integrity`` (from verifying it)."""
    issues = _evidence(captures)
    for person in people:
        issues += _findings(person, captures)
    issues += _coverage(items)
    order = {BLOCKING: 0, WARNING: 1}
    issues.sort(key=lambda i: order[i["severity"]])
    blocking = sum(1 for i in issues if i["severity"] == BLOCKING)
    warnings = len(issues) - blocking
    relied = sum(1 for p in people for c in (p["data"].get("candidates") or {}).values()
                 if R.relied_on(c) and not c.get("confirmed_from_known"))  # fmt: skip
    if blocking:
        summary = (f"Not ready: {blocking} thing{'s' if blocking != 1 else ''} must be cleared before the case is "
                   "relied on.")  # fmt: skip
    elif warnings:
        summary = f"Ready, with {warnings} thing{'s' if warnings != 1 else ''} a reader should know."
    else:
        summary = "Ready: nothing to clear."
    return {"ready": not blocking, "blocking": blocking, "warnings": warnings, "relied_on": relied,
            "summary": summary, "issues": issues, "checked_at": at}  # fmt: skip


def as_note(result: dict[str, Any], reason: str, by: str) -> tuple[str, str]:
    """The case note recorded when a case is closed although it isn't ready."""
    lines = [f"Closed by {by} with {result['blocking']} thing(s) not cleared. Reason: {reason}", ""]
    lines += [f"- {i['text']}" for i in result["issues"] if i["severity"] == BLOCKING]
    return "Closed before it was ready", "\n".join(lines)[:5000]


def override(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The latest record of the case being closed before it was ready: who, when and why."""
    found = [i for i in items if isinstance((i.get("data") or {}).get("closed_before_ready"), dict)]
    if not found:
        return None
    last = max(found, key=lambda i: str(i.get("created_at") or ""))
    return {**last["data"]["closed_before_ready"], "item_id": last["id"]}
