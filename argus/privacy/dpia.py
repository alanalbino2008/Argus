"""A data protection impact assessment helper for one case (1.242.0).

GDPR Article 35 asks for a DPIA before processing that is likely to result in a high risk to people. Europe's
data-protection authorities list nine criteria (EDPB, WP248 rev.01); processing that meets two or more usually needs
one. Much of the answer is already in the case: whether people are scored against candidates, watched over time,
looked up in breach or commercial people data, combined across many sources, or analysed with AI. This fills in
what the case shows, says what it can't know (whether the people are vulnerable, say), and drafts the description,
the necessity questions and the measures Argus already applies, for the analyst and the data-protection officer to
finish. It decides nothing: it is a starting point that cites what it saw.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from argus.security import keyring, vault
from argus.security.case_access import LAWFUL_BASES
from argus.storage.db import AccountWatchRow, CaseItemRow, CasePlanRow, CaseScanRow, SubjectRow

SENSITIVE_SOURCES = ("breach", "pdl", "people_data", "hibp", "dehashed", "leak")
LARGE_SCALE = 10  # people researched in one case


def _now() -> datetime:
    return datetime.now(UTC)


def _criterion(key: str, label: str, answer: str, why: str) -> dict[str, str]:
    return {"key": key, "label": label, "answer": answer, "why": why}


async def assess(app: Any, case: dict[str, Any]) -> dict[str, Any]:
    db = app.state.db
    async with db.session() as s:
        rows = (await s.scalars(select(SubjectRow).where(SubjectRow.case_id == case["id"]))).all()
        watches = int((await s.scalar(select(func.count()).select_from(AccountWatchRow).where(
            AccountWatchRow.case_id == case["id"]))) or 0)  # fmt: skip
        plans = int((await s.scalar(select(func.count()).select_from(CasePlanRow).where(
            CasePlanRow.case_id == case["id"]))) or 0)  # fmt: skip
        scans = int((await s.scalar(select(func.count()).select_from(CaseScanRow).where(
            CaseScanRow.case_id == case["id"]))) or 0)  # fmt: skip
        items = (await s.scalars(select(CaseItemRow).where(CaseItemRow.case_id == case["id"],
                                                           CaseItemRow.kind == "entity"))).all()  # fmt: skip
    protected = sum(1 for i in items if (i.data or {}).get("protected"))
    people = len(rows)
    watched = watches + sum(1 for r in rows if r.watch)
    sources: set[str] = set()
    people_data = candidates = 0
    for r in rows:
        data = r.data or {}
        found = list((data.get("candidates") or {}).values())
        candidates += len(found)
        sources.update(str(c["source"]) for c in found if c.get("source"))
        if (data.get("known") or {}).get("people_data_basis"):
            people_data += 1
    sensitive = sorted(src for src in sources if any(word in src.lower() for word in SENSITIVE_SOURCES))

    criteria = [
        _criterion(
            "evaluation",
            "Evaluation or scoring (profiling)",
            "yes" if candidates else "no",
            f"{candidates} candidate accounts and records scored against {people} people"
            if candidates
            else "No one has been scored against candidates in this case",
        ),
        _criterion(
            "automated_decision",
            "Automated decisions with legal or similar effect",
            "no",
            "Argus suggests; an analyst confirms or rejects every finding",
        ),
        _criterion(
            "monitoring",
            "Systematic monitoring",
            "yes" if watched else "no",
            f"{watched} watches re-check people or accounts on a schedule"
            if watched
            else "Nothing in the case is watched over time",
        ),
        _criterion(
            "sensitive",
            "Sensitive or highly personal data",
            "yes" if sensitive or people_data else "unknown",
            ("Sources searched: " + ", ".join(sensitive) if sensitive else "")
            + (f"; commercial people data allowed for {people_data}" if people_data else "")
            or "Check whether the case touches health, beliefs, sexuality, criminal records or similar",
        ),
        _criterion(
            "large_scale",
            "Large scale",
            "yes" if people >= LARGE_SCALE else "no",
            f"{people} people researched in this case",
        ),
        _criterion(
            "combining",
            "Matching or combining datasets",
            "yes" if len(sources) >= 2 or scans else "no",
            f"{len(sources)} sources searched, {scans} scans in the case",
        ),
        _criterion(
            "vulnerable",
            "Vulnerable people",
            "yes" if protected else "unknown",
            f"{protected} people marked protected (e.g. a child)"
            if protected
            else "Say whether children, patients, employees or other vulnerable people are involved",
        ),
        _criterion(
            "innovative",
            "Innovative technology (including AI)",
            "yes" if plans else "no",
            f"The AI analyst planned work in this case {plans} times" if plans else "No AI analysis in this case",
        ),
        _criterion(
            "rights",
            "Stops people exercising a right or using a service",
            "unknown",
            "Say whether the outcome could deny someone a job, a service, credit or similar",
        ),
    ]
    met = sum(1 for c in criteria if c["answer"] == "yes")
    unknown = sum(1 for c in criteria if c["answer"] == "unknown")
    if met >= 2:
        verdict = "likely"
        advice = f"{met} of the nine criteria are met: a DPIA is likely required before going further"
    elif met + unknown >= 2:
        verdict = "check"
        advice = f"{met} criteria met and {unknown} to answer: answer them to know whether a DPIA is required"
    else:
        verdict = "unlikely"
        advice = "Fewer than two criteria are met: a DPIA is unlikely to be required (record why)"
    basis = case.get("lawful_basis") or ""
    measures = [
        "Each case states its purpose and authorisation" + (", and its lawful basis" if basis else ""),
        "Searches on a person need a confirmed legitimate purpose, and are audited",
        "Findings stay candidates until an analyst confirms them, with the reasons recorded",
        "Need-to-know: restricted cases are closed to everyone not on them; break-glass is alerted and logged",
        "Every view of a case, every export and every search is in a hash-chained audit log",
        "Retention periods and legal holds; personal-data requests can find, export and erase a person's data",
    ]
    if vault.case_data_encrypted():
        measures.append("Case data is encrypted at rest" + (", with keys wrapped by the organisation's own key service"
                        if keyring.RING.active and getattr(app.state.settings, "kms_provider", "local") != "local"
                        else ""))  # fmt: skip
    if case.get("restricted"):
        measures.append("This case is restricted to its owner and members")
    if case.get("opsec_mode") == "anonymous":
        measures.append("This case searches anonymously and never touches its subjects' own systems")
    return {
        "format": "argus-dpia/1",
        "generated_at": _now().isoformat(),
        "case": {
            "id": case["id"],
            "title": case.get("title", ""),
            "purpose": case.get("purpose", ""),
            "authorization": case.get("authorization", ""),
            "lawful_basis": basis,
            "lawful_basis_label": LAWFUL_BASES.get(basis, "Not recorded"),
            "status": case.get("status"),
            "restricted": bool(case.get("restricted")),
            "legal_hold": bool(case.get("legal_hold")),
        },
        "scale": {
            "people": people,
            "candidates": candidates,
            "sources": sorted(sources),
            "scans": scans,
            "watches": watched,
            "ai_plans": plans,
        },
        "criteria": criteria,
        "met": met,
        "unknown": unknown,
        "verdict": verdict,
        "advice": advice,
        "necessity": [
            "Why can't the purpose be achieved with less data, or without researching people?",
            "Is each person researched in the case necessary to the purpose?",
            "Is each source proportionate to what the case needs (commercial and breach data especially)?",
            "How long does the case need the data, and what happens to it when the case closes?",
            "How will the people concerned be informed, or why is informing them exempt?",
        ],
        "measures": measures,
    }


def to_markdown(a: dict[str, Any]) -> str:
    c = a["case"]
    lines = [f"# Data protection impact assessment: {c['title']}", "",
             f"_Generated by Argus on {a['generated_at'][:10]} from the case as it was; to be completed and signed off "
             "by the analyst and the data-protection officer._", "", "## The processing", "",
             f"- **Purpose:** {c['purpose'] or 'Not recorded'}",
             f"- **Authorisation:** {c['authorization'] or 'Not recorded'}",
             f"- **Lawful basis:** {c['lawful_basis_label']}",
             f"- **Scale:** {a['scale']['people']} people researched, {a['scale']['candidates']} candidates scored, "
             f"{len(a['scale']['sources'])} sources, {a['scale']['scans']} scans, {a['scale']['watches']} watches", "",
             "## Screening (EDPB criteria)", "", "| Criterion | Answer | Why |", "|---|---|---|"]  # fmt: skip
    lines.extend(f"| {k['label']} | {k['answer']} | {k['why'].replace('|', '/')} |" for k in a["criteria"])
    lines += ["", f"**{a['advice']}.**", "", "## Necessity and proportionality", ""]
    lines += [f"- {q}" for q in a["necessity"]]
    lines += ["", "## Measures already in place", ""]
    lines += [f"- {m}" for m in a["measures"]]
    lines += ["", "## Remaining risks and decision", "", "_To be completed._", ""]
    return "\n".join(lines)
