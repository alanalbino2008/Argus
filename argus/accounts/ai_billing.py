"""Every AI analyst request goes through here: it is charged to the workspace's plan when the server charges
for Argus, recorded with its real token use and cost, and refunded if it fails.

* **Charged** only for workspaces made by sign-up on a server that charges (``ARGUS_HOSTED_PLANS``), and only
  when the server's own Claude key pays for it. The owner's workspaces, and Argus Personal (whose account
  service charges its own credits), are not charged here.
* **Credits** come from the plan's monthly allowance first, then bought credits. Not enough: 402, nothing sent.
* **Allowed** only in workspaces that use AI (1.229.0: opt-in per workspace) and within their monthly budget.
* **Recorded** in ``ai_usage`` whatever the plan: model, tokens and the cost at list prices, for the owner
  console's *AI usage*, so the owner can see what AI costs against what customers pay.
"""

from __future__ import annotations

import logging
from typing import Any

from argus.accounts import connect_client
from argus.intel.analyst import AnalystError, price

logger = logging.getLogger(__name__)
OUT_OF_CREDITS = ("This workspace has used its credits for the month: they renew on the 1st, or change plan "
                  "under Settings → Plan and billing.")  # fmt: skip


AI_OFF = ("The AI analyst is off in this workspace. Its administrators can turn it on under Settings → Workspace → "
          "AI analyst.")  # fmt: skip


async def policy(app: Any, workspace_id: str) -> dict[str, Any]:
    """Whether this workspace uses AI, its monthly budget and what it has spent this month (1.229.0)."""
    repo = getattr(app.state, "ai_policy", None)
    found = await repo.get(workspace_id) if repo is not None else {"enabled": True, "monthly_budget_usd": None}
    month = await app.state.ai_usage.month(workspace_id=workspace_id)
    budget = found.get("monthly_budget_usd")
    return {**found, "spent_usd": month["cost_usd"], "requests": month["requests"], "since": month["since"],
            "budget_left_usd": None if budget is None else round(max(0.0, budget - month["cost_usd"]), 4)}  # fmt: skip


async def allowed(app: Any, workspace_id: str) -> None:
    """Raise unless this workspace may send another AI request now: AI on, and budget not used up."""
    found = await policy(app, workspace_id)
    if not found["enabled"]:
        raise AnalystError(403, AI_OFF)
    if found["monthly_budget_usd"] is not None and found["budget_left_usd"] <= 0:
        raise AnalystError(429, f"This workspace's AI budget for the month (US${found['monthly_budget_usd']:.2f}) is "
                                "used up. It renews on the 1st; its administrators can raise it under Settings → "
                                "Workspace → AI analyst.")  # fmt: skip


async def billed_account(app: Any, workspace_id: str) -> str | None:
    """The billing account an AI request in this workspace is charged to, or None if it isn't charged."""
    settings = app.state.settings
    if not settings.hosted_plans or connect_client.ai_access() != "own_key":
        return None
    billing = await app.state.workspace_billing.get(workspace_id)
    return (billing or {}).get("account_id") or None


async def quote(app: Any, workspace_id: str, task: str, chars: int) -> dict[str, Any] | None:
    """What a request would cost this workspace, and what it has left (None when it isn't charged)."""
    account = await billed_account(app, workspace_id)
    if account is None:
        return None
    balance = await app.state.credits.balance(account) or {}
    return {"price": price(task, chars), "available": int(balance.get("available", 0))}


async def run(
    app: Any, workspace_id: str, task: str, material: str, *, by: str = "", extra: str = ""
) -> dict[str, Any]:
    """Run one AI task for a workspace: ``{"output", "model", "cut_off", "via", "credits", "usage"}``.
    ``credits`` is what this workspace was charged (``{"charged", "available"}``), or None. ``extra`` is text sent
    after the material (a draft to verify), priced with it."""
    await allowed(app, workspace_id)
    account = await billed_account(app, workspace_id)
    charge = None
    if account is not None:
        charge = await app.state.credits.charge(
            account, price(task, len(material) + len(extra)), f"ai/{task}", used_by=by[:32]
        )
        if charge is None:
            raise AnalystError(402, OUT_OF_CREDITS)
    try:
        answer = await (connect_client.ai(task, material, extra) if extra else connect_client.ai(task, material))
    except AnalystError:
        if charge is not None:
            await app.state.credits.refund(account, charge, f"ai/{task} failed")
        raise
    usage = answer.get("usage") or {}
    try:
        await app.state.ai_usage.record(
            workspace_id=workspace_id, task=task, model=str(answer.get("model") or ""), via=str(answer.get("via") or ""),
            input_tokens=int(usage.get("input_tokens") or 0), output_tokens=int(usage.get("output_tokens") or 0),
            cost_usd=usage.get("cost_usd"), credits=charge["charged"] if charge else 0,
        )  # fmt: skip
    except Exception:  # recording must never lose the answer the workspace paid for
        logger.exception("Could not record AI usage")
    if charge is not None:
        answer = {**answer, "credits": {"charged": charge["charged"], "available": charge["available"]}}
    return answer
