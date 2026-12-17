"""The AI planner (1.230.0): the AI analyst proposes the next searches for a case; an investigator runs them.

``POST /api/cases/{id}/plans`` asks the AI for a plan (an AI request like the others: opt-in per workspace, within
its budget, confirmed by the investigator, and approved by a second administrator where the workspace asks for
it). Each step is a playbook on a target from the case, checked by :mod:`argus.intel.planner`. Nothing runs on its
own: ``POST .../steps/{n}/run`` runs one step as a playbook run in the case, after the investigator confirms that
a search on a person is necessary and proportionate, and with a second administrator's approval for steps that
search a person or use a paid source when the workspace protects ``plan.step``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from argus.accounts import connect_client
from argus.api.analyst_routes import analyse
from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, ai_gate, audit, in_workspace, require_approval
from argus.api.playbook_routes import launch
from argus.intel.analyst import AnalystError
from argus.intel.playbooks import CATALOGUE
from argus.security.auth import Role
from argus.security.ratelimit import SlidingWindowLimiter

router = APIRouter(prefix="/api", tags=["planner"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))
_limiter = SlidingWindowLimiter(limit=6, window=60, name="planner")


class PlanRequest(BaseModel):
    goal: str = Field(default="", max_length=2000, description="What the investigator wants to find out next")
    acknowledged: bool = Field(
        default=False, description="Confirms the investigator agrees to send this case's material to Anthropic"
    )


class StepRun(BaseModel):
    necessity_confirmed: bool = Field(
        default=False,
        description="For a step that searches a person: confirms it is necessary and proportionate to the case's "
        "purpose",
    )


async def _with_runs(request: Request, case_id: str, plans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each started step with its playbook run's status now."""
    runs = {r["id"]: r for r in await request.app.state.playbooks.for_case(case_id)}
    for plan in plans:
        for step in plan.get("steps", []):
            run = runs.get(step.get("run_id") or "")
            if run is not None:
                step["run"] = {"id": run["id"], "status": run["status"]}
    return plans


@router.get("/cases/{case_id}/plans")
async def case_plans(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The plans proposed for this case, newest first, with what became of each step."""
    await _case(request, ws, case_id)
    return await _with_runs(request, case_id, await request.app.state.case_plans.for_case(case_id))


@router.post("/cases/{case_id}/plans", status_code=201)
async def propose_plan(case_id: str, body: PlanRequest, request: Request, ws: WorkspaceContext = ANALYST):
    """Ask the AI analyst for the next searches. Nothing is run: each step waits for an investigator."""
    if not body.acknowledged:
        raise HTTPException(status_code=428, detail="Confirm that this case's material may be sent to Anthropic "
                                                    "(the company that makes Claude) to plan the next steps")  # fmt: skip
    if connect_client.ai_access() is None:
        raise HTTPException(status_code=503, detail="The AI analyst needs a Claude API key: the owner adds it in the "
                                                    "owner console (AI analyst) or sets ARGUS_ANTHROPIC_API_KEY")  # fmt: skip
    if not await _limiter.allow(ws.principal.key_id):
        raise HTTPException(status_code=429, detail="Too many plans at once; wait a minute")
    case = await _case(request, ws, case_id)
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to plan its next steps")
    await ai_gate(request, ws, f"{case_id}:plan", f"Send the case {case['title'][:80]} to the AI analyst to plan")
    try:
        result, details = await analyse(request.app, case, "plan", by=ws.principal.name, goal=body.goal)
    except AnalystError as exc:
        await audit(request, ws.principal, "case.analyst", case_id, details=exc.details)
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    data = {**result["result"], "model": result.get("model"), "generated_at": result["generated_at"],
            "material": result["material"], "credits": result.get("credits")}  # fmt: skip
    plan = await request.app.state.case_plans.create(workspace_id=ws.id, case_id=case_id, goal=body.goal.strip(),
                                                by=ws.principal.name, data=data)  # fmt: skip
    await audit(request, ws.principal, "case.analyst", case_id, details={**details, "plan": plan["id"]})
    return plan


async def _step(request: Request, ws: WorkspaceContext, case_id: str, plan_id: str,
                n: int) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:  # fmt: skip
    case = await _case(request, ws, case_id)
    plan = await request.app.state.case_plans.get(plan_id, case_id)
    if plan is None or not 0 <= n < len(plan.get("steps", [])):
        raise HTTPException(status_code=404, detail="No such step in this case's plans")
    return case, plan, plan["steps"][n]


@router.post("/cases/{case_id}/plans/{plan_id}/steps/{n}/run", status_code=202)
async def run_step(case_id: str, plan_id: str, n: int, body: StepRun, request: Request,
                   ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Run one planned step: its playbook on its target, in this case, as a playbook run."""
    case, _plan, step = await _step(request, ws, case_id, plan_id, n)
    if step["status"] == "blocked":
        raise HTTPException(status_code=422, detail=step.get("problem") or "This step can't run")
    if step["status"] != "proposed":
        raise HTTPException(status_code=409, detail=f"This step was already {step['status']}")
    if case["status"] != "open":
        raise HTTPException(status_code=409, detail="Reopen the case to run a playbook in it")
    if step["people_data"] and not body.necessity_confirmed:
        raise HTTPException(status_code=428, detail=f"This step searches a person ({step['target'][:80]}). Confirm "
                                                    "that it is necessary and proportionate to the case's purpose: "
                                                    f"{case['purpose'][:300]}")  # fmt: skip
    if step["needs_approval"]:
        what = "searches a person" if step["people_data"] else "uses a paid source"
        await require_approval(request, ws, "plan.step", f"{plan_id}:{n}",
                               f"Run {step['name']} on {step['target'][:80]} (an AI-planned step that {what})")  # fmt: skip
    plans = request.app.state.case_plans
    if await plans.update_step(plan_id, n, "proposed", status="starting") is None:
        raise HTTPException(status_code=409, detail="This step was started or dismissed meanwhile")
    try:
        run = await launch(request, ws, case, CATALOGUE[step["tool"]], step["target"],
                           plan={"id": plan_id, "step": n, "people_data": step["people_data"],
                                 "necessity_confirmed": body.necessity_confirmed})  # fmt: skip
    except BaseException:
        await plans.update_step(plan_id, n, "starting", status="proposed")
        raise
    await plans.update_step(plan_id, n, "starting", status="started", run_id=run["id"], by=ws.principal.name,
                            at=datetime.now(UTC).isoformat())  # fmt: skip
    await audit(request, ws.principal, "plan.step", plan_id,
                details={"case": case_id, "step": n, "action": "run", "playbook": step["tool"], "run": run["id"],
                         "people_data": step["people_data"], "paid": bool(step["paid"]),
                         "necessity_confirmed": body.necessity_confirmed, "only_web_pages": step["only_web_pages"]})  # fmt: skip
    return run


@router.post("/cases/{case_id}/plans/{plan_id}/steps/{n}/dismiss")
async def dismiss_step(case_id: str, plan_id: str, n: int, request: Request, ws: WorkspaceContext = ANALYST):
    """Leave a planned step out."""
    _, _plan, step = await _step(request, ws, case_id, plan_id, n)
    if step["status"] not in ("proposed", "blocked"):
        raise HTTPException(status_code=409, detail=f"This step was already {step['status']}")
    changed = await request.app.state.case_plans.update_step(plan_id, n, step["status"], status="dismissed",
                                                        by=ws.principal.name, at=datetime.now(UTC).isoformat())  # fmt: skip
    if changed is None:
        raise HTTPException(status_code=409, detail="This step was started or dismissed meanwhile")
    await audit(request, ws.principal, "plan.step", plan_id,
                details={"case": case_id, "step": n, "action": "dismiss", "playbook": step["tool"]})  # fmt: skip
    return changed
