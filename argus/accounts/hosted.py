"""Argus as a paid service on this server: each signed-up workspace is a customer on a plan.

* **Who is charged.** Only workspaces made by sign-up (they have a ``workspace_billing`` record). The owner's
  workspaces, and ones an administrator creates, are never charged. Nothing is charged at all unless the owner
  turns on *Charge for Argus on this server* (``ARGUS_HOSTED_PLANS``).
* **The billing account** of a workspace is a ``subscriber_accounts`` row: plan, status, paid-until date, Stripe
  customer and credits. Stripe's webhook keeps it up to date exactly as for Argus Personal, so payments,
  renewals, failed payments, refunds and disputes behave the same.
* **What a plan allows.**
  - No plan chosen yet: the workspace can be read, but nothing can be started (402, ``plan_required``).
  - Trial, active, or a failed payment still in its grace period: everything the plan includes.
  - Ended, cancelled or suspended: read-only (402). Deleting and exporting always work: people can take their
    data away.
  - Closing (its customer closed it, 1.140.0): read-only (409) until its data is deleted, or it is reopened.
  - Features a plan lacks (monitoring and watches, branded reports, playbooks) answer 403 with ``upgrade``.
  - People: Personal and Professional are for one person; Business pays per seat, one seat per member.
  - Scheduled work (scans, watches, scheduled reports) runs only while the plan is live, includes monitoring,
    and the workspace isn't closing (:func:`runs_scheduled`, 1.144.0). The schedules are kept and resume when
    a plan allows them.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from functools import partial
from typing import Any

from fastapi import HTTPException, Request

from argus.accounts import features
from argus.accounts.plans import PLANS

SELLABLE = ("personal", "professional", "business")
LIVE = ("trialing", "active", "past_due")
WRITE_METHODS = {"POST", "PUT", "PATCH"}
# always allowed, whatever the plan: taking data away, and choosing or paying for a plan
ALWAYS = re.compile(
    r"(/export|/report|/bundle|/download|/evidence-bundle)(/|$|\?)"
    r"|^/api/(plan|account|signin|workspace-data)"
)
NO_PLAN = "Choose a plan to start working in this workspace: Settings → Plan and billing."
CLOSING = (
    "This workspace is closing: it's read-only until its data is deleted. Reopen it under Settings → "
    "Your data to keep it."
)
ENDED = "This workspace's plan has ended: it's read-only until a plan is chosen (Settings → Plan and billing)."
CACHE_SECONDS = 20.0
logger = logging.getLogger("argus.accounts.hosted")
_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def charging(request: Request) -> bool:
    settings = request.app.state.settings
    return bool(settings.hosted_plans)


def forget(workspace_id: str | None = None) -> None:
    """Drop cached plan states (after a change), one workspace's or all."""
    if workspace_id is None:
        _cache.clear()
    else:
        _cache.pop(workspace_id, None)


def _aware(value: Any) -> datetime | None:
    if not value:
        return None
    when = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def describe(account: dict[str, Any] | None) -> dict[str, Any]:
    """A billing account as the plan pages show it."""
    if account is None:
        return {"chosen": False, "active": False, "plan": None, "label": "No plan yet", "status": None,
                "valid_until": None, "features": [], "seats": 0}  # fmt: skip
    until = _aware(account.get("valid_until"))
    active = account.get("status") in LIVE and bool(until and until > datetime.now(timezone.utc))
    plan = str(account.get("plan") or "trial")
    info = PLANS.get(plan, {})
    return {
        "chosen": True,
        "active": active,
        "plan": plan,
        "label": info.get("label", plan),
        "status": account.get("status"),
        "valid_until": until.isoformat() if until else None,
        "features": list(info.get("features", [])),
        "seats": int(account.get("seats") or 1) if plan == "business" else 1,
        "has_billing": str(account.get("billing_reference") or "").startswith("cus_"),
    }


async def state(request: Request, workspace_id: str) -> dict[str, Any]:
    """The workspace's plan: ``managed`` False when it isn't charged for."""
    return await state_of(request.app.state, workspace_id)


async def state_of(app_state: Any, workspace_id: str) -> dict[str, Any]:
    """:func:`state` without a request (for background jobs)."""
    cached = _cache.get(workspace_id)
    if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    billing = await app_state.workspace_billing.get(workspace_id) if app_state.settings.hosted_plans else None
    if billing is None:
        result: dict[str, Any] = {"managed": False}
    else:
        account = await app_state.subscribers.get(billing["account_id"]) if billing["account_id"] else None
        workspace = await app_state.workspaces.get(workspace_id) or {}
        result = {"managed": True, **describe(account), "billing": billing, "closing": workspace.get("closing")}
    _cache[workspace_id] = (time.monotonic(), result)
    return result


async def runs_scheduled(app_state: Any, workspace_id: str | None) -> bool:
    """Whether a workspace's scheduled work (scans, watches, scheduled reports) may run now.

    On a server that charges for Argus, only while the workspace has a live plan that includes monitoring and
    isn't closing. The schedules themselves are kept: they run again as soon as a plan allows them."""
    if not workspace_id or not app_state.settings.hosted_plans:
        return True
    try:
        plan = await state_of(app_state, workspace_id)
    except Exception:  # can't tell: let it run rather than silently stop customers' monitoring
        logger.exception("Plan check for scheduled work in %s failed", workspace_id)
        return True
    if not plan["managed"]:
        return True
    return bool(plan["active"] and not plan.get("closing") and "monitoring" in plan["features"])


def scheduled_check(app_state: Any) -> Callable[[str | None], Awaitable[bool]]:
    """:func:`runs_scheduled` bound to the app, for the schedulers."""
    return partial(runs_scheduled, app_state)


async def gate(request: Request, workspace_id: str, platform_admin: bool) -> None:
    """Refuse a write the workspace's plan doesn't allow (called once the workspace is known)."""
    if request.method not in WRITE_METHODS or platform_admin or not charging(request):
        return
    path = request.url.path
    if ALWAYS.search(path):
        return
    plan = await state(request, workspace_id)
    if not plan["managed"]:
        return
    if plan.get("closing"):
        raise HTTPException(status_code=409, detail=CLOSING, headers={"X-Argus-Plan": "closing"})
    if not plan["chosen"]:
        raise HTTPException(status_code=402, detail=NO_PLAN, headers={"X-Argus-Plan": "required"})
    if not plan["active"]:
        raise HTTPException(status_code=402, detail=ENDED, headers={"X-Argus-Plan": "ended"})
    feature = features.needed(path)
    if feature and feature not in plan["features"]:
        raise HTTPException(status_code=403, detail=upgrade_message(feature), headers={"X-Argus-Plan": "upgrade"})


def upgrade_message(feature: str) -> str:
    plans = [PLANS[p]["label"] for p in SELLABLE if feature in PLANS[p].get("features", [])]
    what = features.LABELS.get(feature, feature)
    return f"{what} {'are' if what.endswith('s') else 'is'} included in the {' and '.join(plans)} plans: change plan under Settings → Plan and billing."


async def check_seat(request: Request, workspace_id: str, members_now: int) -> None:
    """Adding someone to a charged workspace needs a free seat (Business), or is refused (one-person plans)."""
    if not charging(request):
        return
    plan = await state(request, workspace_id)
    if not plan["managed"]:
        return
    if plan.get("plan") not in ("business", "trial") or not plan["active"]:
        raise HTTPException(
            status_code=402, detail="Inviting people needs the Business plan: Settings → Plan and billing."
        )
    seats = plan["seats"] if plan["plan"] == "business" else 3  # a trial can try a small team
    if members_now >= seats:
        raise HTTPException(
            status_code=402, detail=f"All {seats} seats are taken: add seats in Settings → Plan and billing."
        )


def trial_until(request: Request) -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=int(request.app.state.settings.trial_days))


__all__ = ["SELLABLE", "charging", "check_seat", "describe", "forget", "gate", "state", "trial_until"]
