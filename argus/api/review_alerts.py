"""Alerts that a finding awaits another analyst's review: raised only when someone could do it, and closed again
once nobody needs to (2.1.1).

Before 2.1.1 every consequential finding marked theirs raised an alert, also in a workspace with one analyst, where
nobody can act on it; and an alert stayed open after the review was given or the attribution withdrawn.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from sqlalchemy import select

from argus.intel import review as R
from argus.security import vault
from argus.security.auth import Role
from argus.storage.case_repo import visible
from argus.storage.db import AlertRow, CaseRow
from argus.storage.monitor_repo import OPEN

logger = logging.getLogger("argus.review_alerts")
SWEEP_SECONDS = 3600
BY = "Argus"
SETTLED = "Closed by Argus: the finding no longer awaits a review."
NOBODY = ("Closed by Argus: nobody else in this workspace can review it. It stays listed under the case's "
          "Second reviews.")  # fmt: skip


async def someone_can_review(app: Any, workspace_id: str, case: CaseRow | dict[str, Any],
                             cand: dict[str, Any]) -> bool:  # fmt: skip
    """Whether anyone but those who have already judged the finding could review it: another member with analyst
    access who can open the case. Where nobody has an account, the API keys are the analysts; where people do,
    a key is a script or the operator's (the bootstrap key), not a colleague to wait for."""
    review = cand.get("review") or {}
    judged = {cand.get("decided_ref"), *(r.get("ref") for r in review.get("reviews") or [])}
    names = {str(n).lower() for n in (cand.get("decided_by"), *(r.get("by") for r in review.get("reviews") or [])) if n}

    def able(role: str) -> bool:
        return Role(role).rank >= Role.ANALYST.rank

    analysts = [m for m in await app.state.workspaces.members(workspace_id) if not m["disabled"] and able(m["role"])]
    for m in analysts:
        name = m["email"] or m["name"] or m["user_id"]
        if R.ref(f"user:{m['user_id']}") not in judged and name.lower() not in names and visible(case, name):
            return True
    if analysts:
        return False
    for k in await app.state.keys.list(workspace_id):
        if (not k["revoked"] and not k["expired"] and able(k["role"]) and R.ref(k["id"]) not in judged
                and k["name"].lower() not in names and str(k["created_by"] or "").lower() not in names
                and visible(case, k["name"])):  # fmt: skip
            return True
    return False


def request_of(alert: dict[str, Any]) -> dict[str, Any] | None:
    """What a review alert asks for, or None for any other alert."""
    summary = alert.get("summary")
    asked = summary.get("review_request") if isinstance(summary, dict) else None
    return asked if isinstance(asked, dict) else None


async def close_for(app: Any, workspace_id: str, candidate_id: str, subject_id: str, note: str = SETTLED) -> int:
    """Close the open alerts asking for a review of one finding."""
    closed = 0
    for alert in await app.state.monitors.alerts(workspace_id=workspace_id, limit=1000, statuses=list(OPEN)):
        asked = request_of(alert)
        if asked and asked.get("candidate") == candidate_id and asked.get("subject") == subject_id:
            await app.state.monitors.update_alert(alert["id"], workspace_id=workspace_id, by=BY, status="resolved",
                                                  note=note)  # fmt: skip
            closed += 1
    return closed


async def sweep(app: Any) -> int:
    """Close every open review alert that is settled, or that nobody could act on. Returns how many."""
    async with app.state.monitors.db.session() as s:
        rows = (await s.execute(select(AlertRow.id, AlertRow.workspace_id, AlertRow.summary)
                                .where(AlertRow.status.in_(OPEN), AlertRow.monitor_id.is_(None)))).all()  # fmt: skip
    closed = 0
    for alert_id, workspace_id, summary in rows:
        asked = request_of({"summary": summary})
        if not asked:
            continue
        data = await app.state.subjects.data(str(asked.get("subject"))) or {}
        cand = (data.get("candidates") or {}).get(asked.get("candidate"))
        async with app.state.monitors.db.session() as s:
            case = await s.get(CaseRow, str(asked.get("case")))
        if (cand is None or case is None or cand.get("status") != "confirmed"
                or (cand.get("review") or {}).get("state") not in R.OPEN):  # fmt: skip
            note = SETTLED
        elif not await someone_can_review(app, workspace_id, case, cand):
            note = NOBODY
        else:
            continue
        await app.state.monitors.update_alert(alert_id, workspace_id=workspace_id, by=BY, status="resolved", note=note)
        closed += 1
    return closed


async def run_forever(app: Any) -> None:
    while True:
        try:
            closed = await sweep(app) if vault.ready() else 0  # with the case vault locked, nothing can be read: wait
            if closed:
                logger.info("Closed %d review alerts nobody needs to act on", closed)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Review alert sweep failed")
        await asyncio.sleep(SWEEP_SECONDS)
