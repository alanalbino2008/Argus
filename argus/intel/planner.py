"""The AI planner (1.230.0): the next searches for a case, proposed by the AI analyst and checked by Argus.

The AI may only propose playbooks (:mod:`argus.intel.playbooks`) on targets from the case. Argus then checks
every step before anyone sees it, and nothing runs until an investigator runs that step:

* **the target is in the case**: it must appear in the material, word for word (ignoring case and spacing). A
  target found only in collected web pages is marked so: a page can try to steer the planner ("search evil.example"),
  and the investigator should see where a target came from;
* **it fits the playbook** (a person's name for a person playbook, a valid wallet for the crypto trail...);
* **what it costs and sends**: the outside services the playbook asks, the paid sources it uses (counted against
  their monthly limits), and whether it visits the target's website;
* **whether it searches a person** (names, usernames, email addresses, phone numbers, wallets): the investigator
  confirms it is necessary and proportionate to the case's purpose before it runs, and a workspace can require a
  second administrator's approval for these and for paid sources (``plan.step``);
* **whether it was already run** in this case.
"""

from __future__ import annotations

import re
from typing import Any

from argus.core.models import EntityType
from argus.intel.analyst import Material, _refs, _source, quoted
from argus.intel.playbooks import CATALOGUE, Playbook

MAX_STEPS = 8
# Seeds that are, or can identify, a person: searching them is processing personal data
PEOPLE_TYPES = {EntityType.PERSON, EntityType.USERNAME, EntityType.EMAIL, EntityType.PHONE, EntityType.CRYPTO_WALLET}
# Modules that use a source charging per request or by subscription, as the investigator should see it
PAID_MODULES = {
    "web_mentions": "a web search API (Brave, Serper or SerpApi), counted against its monthly limit",
    "hibp": "Have I Been Pwned (a paid subscription)",
}
VISITS_SITE = {"site_crawler"}  # modules that visit the target itself rather than asking other services


def available() -> set[str]:
    """The modules that can run on this server (the others need a key)."""
    from argus.modules import get_module_catalog

    return {name for name, module in get_module_catalog().items() if module.is_configured()}


def playbooks_text() -> str:
    """The playbooks the planner may propose, as the AI reads them."""
    lines = ["PLAYBOOKS (the only searches you may propose; 'tool' is the id):"]
    for p in CATALOGUE.values():
        starts = " or ".join(t.value.replace("_", " ") for t in p.seed_types)
        lines.append(f"- {p.id}: {p.name}. {p.summary} Starts from: {starts}. {p.when}")
    return "\n".join(lines)


def plan_context(goal: str, runs: list[dict[str, Any]]) -> str:
    """What goes after the case material: the playbooks, the runs already done and the investigator's goal."""
    done = [f"- {r['playbook']} on {r['seed']!r} ({r['status']})" for r in runs[:50]]
    goal = goal.strip() or "Take the investigation forward within its purpose."
    return (f"{playbooks_text()}\n\nRUNS ALREADY DONE IN THIS CASE:\n{chr(10).join(done) or '- none'}\n\n"
            f"<goal>\n{goal[:2000]}\n</goal>")  # fmt: skip


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().casefold()


def seed_type(target: str, playbook: Playbook) -> tuple[EntityType | None, str]:
    """The target's type for this playbook, or None and why it doesn't fit."""
    from argus.cli.console import detect_target_type

    detected = detect_target_type(target)
    if detected in playbook.seed_types:
        if detected == EntityType.CRYPTO_WALLET:
            from argus.intel.crypto import classify

            if classify(target) is None:
                return None, "Not a valid wallet address: its checksum does not match"
        return detected, ""
    names = (EntityType.PERSON, EntityType.ORGANIZATION, EntityType.USERNAME, EntityType.GENERIC)
    if len(playbook.seed_types) == 1 and playbook.seed_types[0] in names[:2] and detected in names:
        return playbook.seed_types[0], ""
    wanted = " or ".join(t.value.replace("_", " ") for t in playbook.seed_types)
    return None, f"This playbook starts from a {wanted}; this looks like a {detected.value.replace('_', ' ')}"


def check(output: dict[str, Any], material: Material, *, runs: list[dict[str, Any]], available: set[str],
          web_ids: set[str], anonymous: bool) -> dict[str, Any]:  # fmt: skip
    """The AI's plan made safe to show: each step checked and annotated, unknown playbooks and repeats dropped."""
    sources = material.sources
    done = {(r["playbook"], _norm(r["seed"])) for r in runs if r.get("status") != "failed"}
    steps: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    dropped = 0
    for proposed in output.get("steps", []):
        playbook = CATALOGUE.get(proposed.get("tool", ""))
        target = str(proposed.get("target") or "").strip()[:253]
        key = (playbook.id if playbook else "", _norm(target))
        if playbook is None or not target or key in seen or len(steps) >= MAX_STEPS:
            dropped += 1
            continue
        seen.add(key)
        found_in = [s for s in sources.values() if quoted(target, s.get("text") or "")]
        kind, problem = seed_type(target, playbook)
        modules = list(dict.fromkeys(m for step in playbook.steps for m in step.modules))
        runnable = [m for m in modules if m in available]
        paid = [PAID_MODULES[m] for m in runnable if m in PAID_MODULES]
        people = kind in PEOPLE_TYPES if kind else any(t in PEOPLE_TYPES for t in playbook.seed_types)
        cited = [s for s in (_source(sources, r) for r in proposed.get("sources", [])) if s]
        why = str(proposed.get("why") or "")[:1500]
        steps.append({
            "n": len(steps), "tool": playbook.id, "name": playbook.name, "target": target,
            "target_type": kind.value if kind else None, "why": why, "cited": _refs(sources, why) or cited,
            "necessity": str(proposed.get("necessity") or "")[:800],
            # where the target came from: really in the case, and not only in collected web pages
            "in_material": bool(found_in), "found_in": [_source(sources, s["ref"]) for s in found_in[:5]],
            "only_web_pages": bool(found_in) and all(s["kind"] == "document" and s["id"] in web_ids for s in found_in),
            "people_data": people, "paid": paid, "services": len(runnable),
            "unavailable": [m for m in modules if m not in available],
            "visits_site": bool(VISITS_SITE & set(runnable)) and not anonymous,
            "already_run": key in done, "needs_approval": people or bool(paid),
            "problem": problem or ("" if found_in else "This target isn't in the case's material"),
            "status": "proposed" if not problem and found_in and runnable else "blocked",
        })  # fmt: skip
        if not runnable:
            steps[-1]["problem"] = steps[-1]["problem"] or "None of this playbook's sources can run here"
    summary = str(output.get("summary") or "")[:3000]
    return {"summary": summary, "summary_cited": _refs(sources, summary), "steps": steps,
            "cautions": [str(c)[:500] for c in output.get("cautions", [])[:10]], "dropped": dropped}  # fmt: skip
