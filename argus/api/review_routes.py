"""Review (1.240.0): what is waiting for this person, in one list they can work through on a phone.

``GET /api/review`` gathers three kinds of work, each answered with the endpoints that already exist:

- **approvals** another administrator asked for, which this administrator can approve or reject
  (``POST /api/approvals/{id}/approve|reject``), and the caller's own requests still waiting for someone else;
- **alerts** still open that are theirs or nobody's yet, most severe first, without second reviews of what they
  marked themselves (``POST /api/alerts/{id}/acknowledge``,
  ``PATCH /api/alerts/{id}``);
- **planned steps** the AI analyst proposed in open cases they can open, waiting for an investigator
  (``POST /api/cases/{id}/plans/{plan}/steps/{n}/run|dismiss``).

It only reads. Who may do what is decided by those endpoints, as from any other page; ``can`` says what the caller's
role allows so the page doesn't offer what would be refused.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Request

from argus.api import review_alerts
from argus.api.deps import WorkspaceContext, in_workspace
from argus.intel.review import can_review, ref
from argus.security.auth import Role

router = APIRouter(prefix="/api", tags=["review"])
VIEWER = Depends(in_workspace(Role.VIEWER))

SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_ALERTS = 30
MAX_STEPS = 30


def _same(a: str | None, b: str) -> bool:
    return (a or "").strip().lower() == b.strip().lower()


@router.get("/review")
async def review(request: Request, ws: WorkspaceContext = VIEWER) -> dict[str, Any]:
    """What is waiting for the caller: approvals to decide, alerts to triage, planned steps to run."""
    me = ws.principal.name
    admin = ws.role == Role.ADMIN
    analyst = ws.role.rank >= Role.ANALYST.rank

    pending = await request.app.state.approvals.list(ws.id, status="pending")
    to_decide = [a for a in pending if admin and not _same(a["requested_by"], me)]
    waiting = [a for a in pending if _same(a["requested_by"], me)]

    alerts = await request.app.state.monitors.alerts(workspace_id=ws.id, limit=200,
                                                     statuses=["open", "investigating"])  # fmt: skip
    # An alert that only announces an approval request is the request itself, which is listed above.
    alerts = [_alert(a) for a in alerts if (not a["assignee"] or _same(a["assignee"], me))
              and not (isinstance(a.get("summary"), dict) and "approval_request" in a["summary"])
              and await _theirs_to_review(request, ws, a)]  # fmt: skip
    alerts.sort(key=lambda a: (SEVERITY.get(str(a["severity"]).lower(), 5), a["acknowledged_at"] is not None,
                               -_stamp(a["created_at"])))  # fmt: skip

    steps: list[dict[str, Any]] = []
    if analyst:
        cases = {c["id"]: c for c in await request.app.state.cases.list_cases(workspace_id=ws.id, who=me)}
        for plan in await request.app.state.case_plans.recent(ws.id):
            case = cases.get(plan["case_id"])
            if case is None or case.get("status") != "open" or case.get("access") == "break_glass":
                continue  # a break-glass opening is read only, so its steps can't be run from here
            for step in plan.get("steps", []):
                if step.get("status") != "proposed":
                    continue
                steps.append({
                    "case_id": case["id"], "case_title": case["title"], "case_purpose": case.get("purpose", ""),
                    "plan_id": plan["id"], "proposed_at": plan.get("created_at"), "n": step["n"],
                    "name": step.get("name", ""), "target": step.get("target", ""), "why": step.get("why", ""),
                    "necessity": step.get("necessity", ""), "people_data": bool(step.get("people_data")),
                    "paid": list(step.get("paid") or []), "needs_approval": bool(step.get("needs_approval")),
                    "visits_site": bool(step.get("visits_site")), "already_run": bool(step.get("already_run")),
                })  # fmt: skip

    return {
        "you": me,
        "can": {"decide": admin, "triage": analyst, "run": analyst},
        "approvals": to_decide,
        "waiting": waiting,
        "alerts": alerts[:MAX_ALERTS],
        "steps": steps[:MAX_STEPS],
        "counts": {
            "approvals": len(to_decide),
            "waiting": len(waiting),
            "alerts": len(alerts),
            "steps": len(steps),
            "total": len(to_decide) + len(alerts) + len(steps),
        },
    }


async def _theirs_to_review(request: Request, ws: WorkspaceContext, alert: dict[str, Any]) -> bool:
    """Not a second review of a finding the caller marked theirs, or has reviewed: that is for somebody else."""
    asked = review_alerts.request_of(alert)
    if asked is None:
        return True
    data = await request.app.state.subjects.data(str(asked.get("subject"))) or {}
    cand = (data.get("candidates") or {}).get(asked.get("candidate"))
    return cand is not None and can_review(cand, ref(ws.principal.key_id), ws.principal.name)[0]


def _alert(alert: dict[str, Any]) -> dict[str, Any]:
    """An alert as a card shows it: its structured summary becomes one line of detail."""
    summary = alert.get("summary")
    detail = summary if isinstance(summary, str) else ""
    if isinstance(summary, dict) and isinstance(summary.get("brand_watch"), dict):
        found = summary["brand_watch"].get("findings") or []
        detail = " · ".join(str(f.get("display") or f.get("name") or "") for f in found[:6] if isinstance(f, dict))
    keep = ("id", "severity", "headline", "target", "created_at", "acknowledged_at", "status", "assignee")
    return {**{k: alert.get(k) for k in keep}, "detail": detail[:300]}


def _stamp(value: str | None) -> float:
    try:
        return datetime.fromisoformat(value).timestamp() if value else 0.0
    except ValueError:
        return 0.0
