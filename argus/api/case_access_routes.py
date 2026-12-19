"""Need-to-know access (1.241.0): the workspace's case policy and break-glass into restricted cases.

See :mod:`argus.security.case_access` for the rules. Break-glass is refused unless the workspace allows it,
is read only, lasts a few hours at most, and is never silent: audited, a high-severity alert in the workspace,
and a notice in the inbox of the case's owner and members, any of whom can end it early.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, audit, in_workspace, require_approval
from argus.security.auth import Role
from argus.security.case_access import LAWFUL_BASES, MAX_HOURS, MIN_REASON, REQUIRE_LEVELS
from argus.storage.case_repo import visible
from argus.storage.db import CaseRow

router = APIRouter(prefix="/api", tags=["case access"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ADMIN = Depends(in_workspace(Role.ADMIN))


class PolicyUpdate(BaseModel):
    require_basis: str | None = Field(default=None, description="off | people | all")
    break_glass: bool | None = Field(default=None, description="Let administrators open restricted cases")
    break_glass_hours: int | None = Field(default=None, ge=1, le=MAX_HOURS)


class BreakGlassRequest(BaseModel):
    reason: str = Field(min_length=MIN_REASON, max_length=500, description="Why you need to open this case now")
    hours: int | None = Field(default=None, ge=1, le=MAX_HOURS, description="Default: the workspace's maximum")


def _policies(request: Request) -> Any:
    return request.app.state.case_policies


@router.get("/case-access/policy")
async def get_case_policy(request: Request, ws: WorkspaceContext = VIEWER):
    """The workspace's case policy, with the lawful bases a case can record."""
    return {**await _policies(request).get(ws.id), "levels": list(REQUIRE_LEVELS),
            "lawful_bases": [{"code": k, "label": v} for k, v in LAWFUL_BASES.items()], "max_hours": MAX_HOURS}  # fmt: skip


@router.put("/case-access/policy")
async def set_case_policy(body: PolicyUpdate, request: Request, ws: WorkspaceContext = ADMIN):
    before = await _policies(request).get(ws.id)
    try:
        policy = await _policies(request).set(ws.id, ws.principal.name, **body.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    changed = {k: [before[k], policy[k]] for k in ("require_basis", "break_glass", "break_glass_hours")
               if before[k] != policy[k]}  # fmt: skip
    await audit(request, ws.principal, "case_policy.update", ws.id, details={"changed": changed})
    if changed.get("break_glass") == [False, True]:  # everyone who looks after the workspace hears of it
        await _alert(request, ws, "medium", f"{ws.principal.name} allowed break-glass into restricted cases",
                     {"break_glass_allowed": {"by": ws.principal.name, "hours": policy["break_glass_hours"]}})  # fmt: skip
    return {**policy, "levels": list(REQUIRE_LEVELS),
            "lawful_bases": [{"code": k, "label": v} for k, v in LAWFUL_BASES.items()], "max_hours": MAX_HOURS}  # fmt: skip


@router.get("/case-access/restricted")
async def restricted_cases(request: Request, ws: WorkspaceContext = ADMIN):
    """The restricted cases an administrator is not a member of, for break-glass. Never their titles or
    purposes: only that they exist, whose they are, and whether the administrator holds a grant now."""
    if not (await _policies(request).get(ws.id))["break_glass"]:
        raise HTTPException(status_code=403, detail="This workspace doesn't allow break-glass into restricted cases")
    who = ws.principal.name
    async with request.app.state.db.session() as s:
        rows = (await s.scalars(select(CaseRow).where(CaseRow.workspace_id == ws.id, CaseRow.restricted.is_(True))
                                .order_by(CaseRow.updated_at.desc()))).all()  # fmt: skip
    hidden = [r for r in rows if not visible(r, who)]
    grants = await request.app.state.break_glass.active(ws.id, who, [r.id for r in hidden])
    return [{"id": r.id, "owner": r.created_by, "members": len(r.members or []), "status": r.status,
             "legal_hold": bool(r.legal_hold), "created_at": r.created_at.isoformat() if r.created_at else None,
             "break_glass": grants.get(r.id)} for r in hidden]  # fmt: skip


@router.post("/cases/{case_id}/break-glass", status_code=201)
async def break_glass(case_id: str, body: BreakGlassRequest, request: Request, ws: WorkspaceContext = ADMIN):
    """Open a restricted case you are not a member of: read only, for a few hours, never silently."""
    policy = await _policies(request).get(ws.id)
    if not policy["break_glass"]:
        raise HTTPException(status_code=403, detail="This workspace doesn't allow break-glass into restricted cases")
    reason = " ".join(body.reason.split())
    if len(reason) < MIN_REASON:
        raise HTTPException(status_code=422, detail=f"Give the reason in at least {MIN_REASON} characters")
    case = await request.app.state.cases.info(case_id)
    if case is None or case["workspace_id"] != ws.id:
        raise HTTPException(status_code=404, detail="Case not found")
    if not case["restricted"] or visible(case, ws.principal.name):
        raise HTTPException(status_code=409, detail="You can already open this case: break-glass isn't needed")
    await require_approval(request, ws, "case.break_glass", case_id, "Open a restricted case by break-glass")
    hours = min(body.hours or policy["break_glass_hours"], policy["break_glass_hours"])
    grant = await request.app.state.break_glass.open(workspace_id=ws.id, case_id=case_id, who=ws.principal.name,
                                                     reason=reason, hours=hours)  # fmt: skip
    details = {"grant": grant["id"], "reason": reason, "hours": hours, "expires_at": grant["expires_at"],
               "owner": case["created_by"]}  # fmt: skip
    await audit(request, ws.principal, "case.break_glass", case_id, details=details)
    await _alert(request, ws, "high", f"{ws.principal.name} opened a restricted case by break-glass",
                 {"break_glass": {**details, "case": case_id, "by": ws.principal.name}}, target=case_id)  # fmt: skip
    for person in dict.fromkeys([case["created_by"], *case["members"]]):
        await request.app.state.collab.notify(workspace_id=ws.id, recipient=person, kind="break_glass",
                                              case_id=case_id, about=grant["id"], actor=ws.principal.name,
                                              text=reason)  # fmt: skip
    return grant


@router.get("/cases/{case_id}/break-glass")
async def break_glass_history(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """Every opening of this case by break-glass, newest first (for its people and the grant's holder)."""
    await _case(request, ws, case_id)
    return await request.app.state.break_glass.history(case_id)


@router.delete("/cases/{case_id}/break-glass/{grant_id}", status_code=204)
async def end_break_glass(case_id: str, grant_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """End a break-glass grant early: the case's owner or a member can, and so can its holder."""
    case = await request.app.state.cases.get(case_id, workspace_id=ws.id, who=ws.principal.name)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    holder = (case.get("break_glass") or {}).get("id") == grant_id
    if case.get("access") == "break_glass" and not holder:
        raise HTTPException(status_code=404, detail="Grant not found")
    ended = await request.app.state.break_glass.end(case_id=case_id, grant_id=grant_id, by=ws.principal.name)
    if ended is None:
        raise HTTPException(status_code=404, detail="Grant not found (it may have ended already)")
    await audit(
        request, ws.principal, "case.break_glass_end", case_id, details={"grant": grant_id, "holder": ended["who"]}
    )
    return Response(status_code=204)


async def _alert(request: Request, ws: WorkspaceContext, severity: str, headline: str, summary: dict[str, Any],
                 target: str = "") -> None:  # fmt: skip
    from argus.observability import metrics

    await request.app.state.monitors.create_alert(
        monitor_id=None, investigation_id="", previous_investigation_id="", target=target or ws.id,
        severity=severity, headline=headline, summary=summary, workspace_id=ws.id,
        public_url=request.app.state.settings.public_url,
    )  # fmt: skip
    metrics.ALERTS_RAISED.labels(severity).inc()


__all__ = ["router"]
