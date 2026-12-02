"""Your details, your plan, and inviting people (Argus as a service on this server).

* ``POST /api/account/details``: names, and for the person who owns a workspace, whether it is for them or a
  business (business name and address). Asked once, after the authenticator is set up, however they signed up.
* ``GET /api/plan``: the workspace's plan, what each plan includes and costs.
* ``POST /api/plan/trial``: the free trial (once per person: it follows their email).
* ``POST /api/plan/checkout`` / ``POST /api/plan/portal``: Stripe's payment page, and its billing page.
* Invitations: adding someone without an account emails them; they can sign up (even when sign-up is closed)
  and join that workspace instead of getting one of their own.

The rules a plan sets are in :mod:`argus.accounts.hosted`.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from argus.accounts import hosted
from argus.accounts import stripe_billing as stripe
from argus.accounts.licence import PLANS
from argus.api.billing_routes import _price, create_checkout, create_portal
from argus.api.deps import WorkspaceContext, audit, get_principal, in_workspace, public_base_url
from argus.security.auth import Principal, Role
from argus.storage.user_repo import LOCAL

logger = logging.getLogger("argus.api.plans")
router = APIRouter(tags=["plans"])
INVITE_TTL = timedelta(days=14)
COUNTRY = r"^[A-Z]{2}$"


class Address(BaseModel):
    line1: str = Field(min_length=1, max_length=200)
    line2: str = Field(default="", max_length=200)
    city: str = Field(min_length=1, max_length=100)
    region: str = Field(default="", max_length=100)
    postcode: str = Field(min_length=1, max_length=20)
    country: str = Field(pattern=COUNTRY, description="ISO 3166 two-letter code, e.g. GB, US, DE")


class Details(BaseModel):
    first_name: str = Field(min_length=1, max_length=80)
    last_name: str = Field(default="", max_length=80)
    preferred_name: str = Field(default="", max_length=80)
    account_type: Literal["personal", "business"] = "personal"
    business_name: str = Field(default="", max_length=200)
    address: Address | None = None
    tax_id: str = Field(default="", max_length=64, description="VAT or other tax number (optional)")


class Choice(BaseModel):
    plan: Literal["personal", "professional", "business"]
    seats: int = Field(default=2, ge=2, le=100)


# ---------------------------------------------------------------------------- whose workspace
async def own_workspace(request: Request, user: dict[str, Any]) -> dict[str, Any] | None:
    """The workspace this person made by signing up (they are its customer), if any."""
    billing = request.app.state.workspace_billing
    owned = await billing.owned_by(user["id"])
    if owned:
        return await request.app.state.workspaces.get(owned[0]["workspace_id"])
    # accounts from before plans existed: the workspace sign-up made for them (created by their email)
    for ws in await request.app.state.workspaces.list_for_user(user["id"]):
        mine = ws.get("role") == "admin" and (ws.get("created_by") or "").lower() == (user.get("email") or "").lower()
        if mine and await billing.get(ws["id"]) is None:
            await billing.ensure(ws["id"], user["id"])
            return ws
    return None


def _is_owner(request: Request, user: dict[str, Any]) -> bool:
    owner = (request.app.state.settings.owner_email or "").strip().lower()
    return bool(owner) and (user.get("email") or "").lower() == owner


async def onboarding(request: Request, principal: Principal) -> dict[str, Any] | None:
    """What a newly signed-up person still has to do before working: their details, then a plan."""
    if not principal.user_id:
        return None
    user = await request.app.state.users.get(principal.user_id)
    if user is None or user["issuer"] != LOCAL or _is_owner(request, user) or principal.platform_admin:
        return None
    ws = await own_workspace(request, user)
    plan = await hosted.state(request, ws["id"]) if ws else {"managed": False}
    return {
        "details": not user.get("details_done"),
        "customer": ws is not None,
        "workspace_id": ws["id"] if ws else None,
        "plan": bool(plan["managed"] and not plan["chosen"]),
        "first_name": user.get("first_name") or "",
        "last_name": user.get("last_name") or "",
        "preferred_name": user.get("preferred_name") or "",
    }


# ---------------------------------------------------------------------------- your details
@router.post("/api/account/details")
async def save_details(body: Details, request: Request, principal: Principal = Depends(get_principal)):
    """Your names, and (for your own workspace) personal or business: a business gives its name and address."""
    if not principal.user_id:
        raise HTTPException(status_code=404, detail="Only people signed in with an account have details")
    users = request.app.state.users
    user = await users.set_profile(principal.user_id, first_name=body.first_name, last_name=body.last_name,
                                   preferred_name=body.preferred_name)  # fmt: skip
    if user is None:
        raise HTTPException(status_code=404, detail="Account not found")
    ws = await own_workspace(request, user)
    if ws is not None:
        if body.account_type == "business":
            if not body.business_name.strip() or body.address is None:
                raise HTTPException(status_code=422, detail="A business needs its name and address")
            await request.app.state.workspace_billing.update(
                ws["id"], account_type="business", business_name=body.business_name.strip(),
                address=body.address.model_dump(), tax_id=body.tax_id.strip() or None)  # fmt: skip
            await request.app.state.workspaces.rename(ws["id"], body.business_name.strip()[:128])
        else:
            await request.app.state.workspace_billing.update(
                ws["id"], account_type="personal", business_name=None, tax_id=None,
                address=body.address.model_dump() if body.address else None)  # fmt: skip
        hosted.forget(ws["id"])
    await users.details_confirmed(principal.user_id)
    await audit(request, principal, "account.details", principal.user_id, details={"type": body.account_type})
    return {"saved": True, "display_name": body.preferred_name.strip() or body.first_name.strip()}


@router.get("/api/account/details")
async def get_details(request: Request, principal: Principal = Depends(get_principal)):
    if not principal.user_id:
        raise HTTPException(status_code=404, detail="Only people signed in with an account have details")
    user = await request.app.state.users.get(principal.user_id) or {}
    ws = await own_workspace(request, user) if user else None
    billing = await request.app.state.workspace_billing.get(ws["id"]) if ws else None
    return {"first_name": user.get("first_name"), "last_name": user.get("last_name"),
            "preferred_name": user.get("preferred_name"), "customer": ws is not None,
            "account_type": (billing or {}).get("account_type", "personal"),
            "business_name": (billing or {}).get("business_name"), "address": (billing or {}).get("address") or None,
            "tax_id": (billing or {}).get("tax_id")}  # fmt: skip


# ---------------------------------------------------------------------------- plans
async def _catalogue(request: Request) -> list[dict[str, Any]]:
    settings = request.app.state.settings
    prices = stripe.plan_prices(settings) if stripe.enabled(settings) else {}
    out = []
    for name in hosted.SELLABLE:
        info = PLANS[name]
        shown = {"amount": int(info.get("price_monthly", 0)) * 100, "currency": settings.price_currency,
                 "interval": "month"}  # fmt: skip
        if prices.get(name):
            shown = await _price(settings, prices[name]) or shown
        out.append({"plan": name, "label": info["label"], "price": shown, "per_seat": bool(info.get("per_seat")),
                    "monthly_credits": int(info.get("monthly_credits", 0)),
                    "features": list(info.get("features", [])), "on_sale": bool(prices.get(name))})  # fmt: skip
    return out


@router.get("/api/plan")
async def my_plan(request: Request, ws: WorkspaceContext = Depends(in_workspace(Role.VIEWER))):
    """This workspace's plan, and the plans it could have."""
    plan = await hosted.state(request, ws.id)
    if not plan["managed"]:
        return {"managed": False, "charging": hosted.charging(request)}
    billing = plan["billing"]
    members = await request.app.state.workspaces.members(ws.id)
    account = await request.app.state.subscribers.get(billing["account_id"]) if billing["account_id"] else None
    return {
        **{k: v for k, v in plan.items() if k != "billing"},
        "members": len(members),
        "can_manage": ws.role == Role.ADMIN and billing["owner_user_id"] == ws.principal.user_id,
        "trial_available": account is None,
        "trial_days": int(request.app.state.settings.trial_days),
        "payments": stripe.enabled(request.app.state.settings),
        "account_type": billing["account_type"],
        "business_name": billing["business_name"],
        "plans": await _catalogue(request),
        "labels": {
            "monitoring": "Monitoring and watches",
            "branded_reports": "Branded reports",
            "playbooks": "Playbooks",
            "team": "A team (members and seats)",
        },
    }


async def _customer(request: Request, ws: WorkspaceContext) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(billing record, its billing account) for the workspace's own customer only."""
    if not hosted.charging(request):
        raise HTTPException(status_code=404, detail="Plans are not used on this server")
    billing = await request.app.state.workspace_billing.get(ws.id)
    if billing is None:
        raise HTTPException(status_code=404, detail="This workspace isn't charged for")
    if billing["owner_user_id"] != ws.principal.user_id or ws.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Only the person who pays for this workspace can change its plan")
    account = await request.app.state.subscribers.get(billing["account_id"]) if billing["account_id"] else None
    return billing, account


async def _billing_account(request: Request, ws: WorkspaceContext, billing: dict[str, Any], *,
                           trial: bool) -> tuple[dict[str, Any], bool]:  # fmt: skip
    """The workspace's billing account, made (or found by email) on first use. (account, newly made)."""
    subscribers = request.app.state.subscribers
    user = await request.app.state.users.get(ws.principal.user_id or "") or {}
    email = (user.get("email") or "").lower()
    found = await subscribers.by_email(email) if email else None
    if found is not None:  # the same person, again: their trial was used, their payments stay theirs
        account, made = found[0], False
    else:
        now = datetime.now(timezone.utc)
        account = await subscribers.create(
            email=email, name=user.get("name") or email, password_hash="!",  # noqa: S106 - no password: never signs in itself
            plan="trial", status="trialing" if trial else "cancelled",
            valid_until=hosted.trial_until(request) if trial else now)  # fmt: skip
        if account is None:
            raise HTTPException(status_code=409, detail="Try again")
        made = True
    await request.app.state.workspace_billing.update(ws.id, account_id=account["id"])
    hosted.forget(ws.id)
    return account, made


@router.post("/api/plan/trial")
async def start_trial(request: Request, ws: WorkspaceContext = Depends(in_workspace(Role.ADMIN))):
    """The free trial: everything Professional has, for the trial's days. Once per person."""
    billing, account = await _customer(request, ws)
    if account is not None:
        raise HTTPException(status_code=409, detail="This workspace already has a plan")
    account, made = await _billing_account(request, ws, billing, trial=True)
    await audit(request, ws.principal, "plan.trial", ws.id, details={"new": made})
    if not made:
        return {"started": False, **hosted.describe(account),
                "detail": "You've had a free trial before: choose a plan to continue."}  # fmt: skip
    return {"started": True, **hosted.describe(account)}


@router.post("/api/plan/checkout")
async def plan_checkout(body: Choice, request: Request, ws: WorkspaceContext = Depends(in_workspace(Role.ADMIN))):
    """Stripe's payment page for a plan; back at Settings → Plan and billing afterwards."""
    billing, account = await _customer(request, ws)
    if account is None:
        account, _ = await _billing_account(request, ws, billing, trial=False)
    if account["status"] == "suspended":
        raise HTTPException(status_code=403, detail="This account is on hold: contact support")
    back = f"{public_base_url(request)}/?plan=1"  # Stripe adds &billing=done or &billing=cancelled
    page = await create_checkout(request, account, f"plan:{body.plan}", body.seats, back,
                                 metadata={"workspace_id": ws.id})  # fmt: skip
    await audit(request, ws.principal, "plan.checkout", ws.id, details={"plan": body.plan})
    return page


@router.post("/api/plan/portal")
async def plan_portal(request: Request, ws: WorkspaceContext = Depends(in_workspace(Role.ADMIN))):
    """Stripe's billing page: card, invoices, change plan or seats, cancel."""
    _billing, account = await _customer(request, ws)
    if account is None:
        raise HTTPException(status_code=404, detail="Nothing has been bought for this workspace yet")
    return await create_portal(request, account, f"{public_base_url(request)}/#/settings")


# ---------------------------------------------------------------------------- invitations
def _invite_key(email: str) -> str:
    return "invite:" + hashlib.sha256(email.strip().lower().encode()).hexdigest()[:48]


async def invite(request: Request, ws: WorkspaceContext, email: str, role: str) -> None:
    """Invite someone without an account: they may sign up, and join this workspace when they do."""
    store = request.app.state.app_state
    key = _invite_key(email)
    now = datetime.now(timezone.utc)
    pending = [i for i in (await store.get(key) or {}).get("invites", [])
               if i["workspace_id"] != ws.id and datetime.fromisoformat(i["expires"]) > now]  # fmt: skip
    pending.append({"workspace_id": ws.id, "role": role, "by": ws.principal.name,
                    "expires": (now + INVITE_TTL).isoformat()})  # fmt: skip
    await store.set(key, {"invites": pending})
    from argus.api.account_auth_routes import _send

    who = await _inviter_name(request, ws)
    await _send(request, email, f"{who} invited you to Argus",
                [f"{who} invited you to the workspace “{ws.workspace['name']}” on Argus.",
                 f"Create your account with this email address within 14 days:\n{public_base_url(request)}/?signup=1",
                 "If you weren't expecting this, ignore this email."])  # fmt: skip


async def _inviter_name(request: Request, ws: WorkspaceContext) -> str:
    if ws.principal.user_id:
        user = await request.app.state.users.get(ws.principal.user_id) or {}
        return user.get("preferred_name") or user.get("first_name") or ws.principal.name
    return ws.principal.name


async def pending_invites(request: Request, email: str) -> list[dict[str, Any]]:
    data = await request.app.state.app_state.get(_invite_key(email)) or {}
    now = datetime.now(timezone.utc)
    return [i for i in data.get("invites", []) if datetime.fromisoformat(i["expires"]) > now]


async def accept_invites(request: Request, user: dict[str, Any]) -> int:
    """A new account joins the workspaces it was invited to (instead of getting one of its own)."""
    email = (user.get("email") or "").lower()
    invites = await pending_invites(request, email) if email else []
    for i in invites:
        if await request.app.state.workspaces.get(i["workspace_id"]):
            await request.app.state.workspaces.set_member(i["workspace_id"], user["id"], i["role"], i["by"])
    if invites:
        await request.app.state.app_state.set(_invite_key(email), {"invites": []})
    return len(invites)


__all__ = ["accept_invites", "invite", "onboarding", "own_workspace", "pending_invites", "router"]
