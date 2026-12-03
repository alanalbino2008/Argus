"""Billing accounts, for the owner: the customers of a server that charges for Argus.

Each signed-up workspace has a billing account (a ``subscriber_accounts`` row): plan, status, paid-until date,
Stripe customer and credits. Stripe's webhook keeps it up to date (``billing_routes``); the owner can also
change it by hand here, from the Business page. Everything here needs a platform administrator, and is only
there while *Charge for Argus on this server* (``ARGUS_HOSTED_PLANS``) is on.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from argus.api.deps import audit, client_ip, require_platform_admin
from argus.security.auth import Principal, Role

router = APIRouter(prefix="/api/accounts", tags=["accounts"])
SERVICE = Principal(key_id="account-service", name="account-service", role=Role.ANALYST)


class AccountUpdate(BaseModel):
    plan: Literal["trial", "personal", "professional", "business"] | None = None
    status: Literal["trialing", "active", "past_due", "cancelled", "suspended"] | None = None
    valid_until: datetime | None = None
    name: str | None = Field(default=None, max_length=255)
    billing_reference: str | None = Field(default=None, max_length=255)


class CreditsRequest(BaseModel):
    amount: int = Field(ge=-1_000_000, le=1_000_000)
    kind: str = Field(default="purchase", pattern="^(purchase|adjustment)$")
    detail: str = Field(default="", max_length=200)


def _service(request: Request) -> Any:
    """The billing accounts, on a server that charges for Argus (404 anywhere else)."""
    if not request.app.state.settings.hosted_plans:
        raise HTTPException(status_code=404, detail="Not found")
    return request.app.state.subscribers


@router.get("")
async def list_accounts(request: Request, _: Principal = Depends(require_platform_admin)):
    return await _service(request).list_accounts()


@router.get("/{account_id}")
async def get_account(account_id: str, request: Request, _: Principal = Depends(require_platform_admin)):
    repo = _service(request)
    account = await repo.get(account_id)
    if account is None:
        raise HTTPException(status_code=404, detail="Account not found")
    return {**account, "payments": await repo.payments(account_id, limit=50)}


@router.patch("/{account_id}")
async def update_account(account_id: str, body: AccountUpdate, request: Request,
                         principal: Principal = Depends(require_platform_admin)):  # fmt: skip
    """Change plan, status or paid-until date by hand (payments do this automatically)."""
    repo = _service(request)
    changes = body.model_dump(exclude_none=True)
    if "valid_until" in changes and changes["valid_until"].tzinfo is None:
        changes["valid_until"] = changes["valid_until"].replace(tzinfo=timezone.utc)
    account = await repo.update(account_id, **changes)
    if account is None:
        raise HTTPException(status_code=404, detail="Account not found")
    from argus.accounts import hosted

    hosted.forget()  # the workspace's plan changes at once
    await audit(request, principal, "account.update", account_id, details={k: str(v) for k, v in changes.items()})
    return account


@router.get("/{account_id}/credits")
async def account_credits(account_id: str, request: Request, _: Principal = Depends(require_platform_admin)):
    _service(request)
    balance = await request.app.state.credits.balance(account_id)
    if balance is None:
        raise HTTPException(status_code=404, detail="Account not found")
    return {**balance, "ledger": await request.app.state.credits.ledger(account_id)}


@router.post("/{account_id}/credits")
async def add_credits(account_id: str, body: CreditsRequest, request: Request,
                      principal: Principal = Depends(require_platform_admin)):  # fmt: skip
    """Add credits, or correct a balance (a goodwill gesture, a mistake put right)."""
    _service(request)
    balance = await request.app.state.credits.add(account_id, body.amount, kind=body.kind,
                                                  detail=body.detail or body.kind)  # fmt: skip
    if balance is None:
        raise HTTPException(status_code=404, detail="Account not found")
    await audit(request, principal, "account.credits", account_id,
                details={"amount": body.amount, "kind": body.kind, "ip": client_ip(request)})  # fmt: skip
    return balance
