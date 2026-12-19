"""Your data: download everything in the workspace, close the workspace, delete your own sign-in (1.140.0).

* ``GET /api/workspace-data``: what closing would mean here, and whether the workspace is closing.
* ``GET /api/workspace-data/export``: everything in the workspace, as a zip (any administrator of it).
* ``POST /api/workspace-data/close``: the workspace's customer closes it: the subscription is cancelled, the
  workspace is read-only, and everything in it is deleted after the waiting time.
* ``POST /api/workspace-data/reopen``: changed their mind, before the data is deleted.
* ``POST /api/account/delete``: someone in another person's workspace deletes their own sign-in.

These always work, whatever the plan: people can always take their data away and leave. See
:mod:`argus.accounts.closure` for what is exported, deleted and kept.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from argus.accounts import closure, hosted
from argus.accounts import stripe_billing as stripe
from argus.api.deps import WorkspaceContext, audit, get_principal, in_workspace
from argus.security.auth import Principal, Role

logger = logging.getLogger("argus.api.closure")
router = APIRouter(tags=["your data"])
ADMIN = Depends(in_workspace(Role.ADMIN))
_exporting: set[str] = set()  # one export at a time per workspace


class Confirm(BaseModel):
    confirm: str = Field(min_length=1, max_length=200, description="The workspace's name, typed to confirm")


class DeleteMe(BaseModel):
    confirm: str = Field(min_length=1, max_length=320, description="Your email address, typed to confirm")


async def _billing(request: Request, ws: WorkspaceContext) -> dict[str, Any]:
    """The workspace's billing record, when this person is its customer (only they can close it)."""
    if not hosted.charging(request):
        raise HTTPException(status_code=404, detail="Workspaces are closed by the server's administrator here")
    billing = await request.app.state.workspace_billing.get(ws.id)
    if billing is None:
        raise HTTPException(status_code=404, detail="This workspace is managed by the server's administrator")
    if billing["owner_user_id"] != ws.principal.user_id:
        raise HTTPException(status_code=403, detail="Only the person who set up this workspace can close it")
    return billing


@router.get("/api/workspace-data")
async def data_state(request: Request, ws: WorkspaceContext = ADMIN):
    workspace = await request.app.state.workspaces.get(ws.id) or {}
    billing = await request.app.state.workspace_billing.get(ws.id) if hosted.charging(request) else None
    return {
        "workspace": {"id": ws.id, "name": workspace.get("name")},
        "can_close": bool(billing and billing["owner_user_id"] == ws.principal.user_id),
        "closing": workspace.get("closing"),
        "grace_days": int(request.app.state.settings.closure_grace_days),
        "legal_holds": await closure.legal_holds(request.app.state.db, ws.id),
    }


@router.get("/api/workspace-data/export")
async def export_data(request: Request, ws: WorkspaceContext = ADMIN):
    """Everything in this workspace, in one zip."""
    if ws.id in _exporting:
        raise HTTPException(status_code=409, detail="An export of this workspace is already being made")
    _exporting.add(ws.id)
    try:
        workspace = await request.app.state.workspaces.get(ws.id) or {"id": ws.id, "name": ws.id}
        members = await request.app.state.workspaces.members(ws.id)
        path = await closure.export(request.app.state.db, workspace, members,
                                    getattr(request.app.state, "evidence_objects", None),
                                    request.app.state.cases.open_file)  # fmt: skip
    finally:
        _exporting.discard(ws.id)
    await audit(request, ws.principal, "workspace.exported", ws.id, details={"bytes": path.stat().st_size})
    name = f"argus-{workspace.get('slug') or ws.id}-{datetime.now(UTC):%Y%m%d}.zip"
    return FileResponse(path, media_type="application/zip", filename=name,
                        background=BackgroundTask(path.unlink, missing_ok=True))  # fmt: skip


async def _cancel_subscription(request: Request, account: dict[str, Any] | None) -> bool:
    """Stop the subscription now, so nothing more is charged. False when there was none to stop."""
    settings = request.app.state.settings
    customer = str((account or {}).get("billing_reference") or "")
    if account is None or not customer.startswith("cus_") or not stripe.enabled(settings):
        return False
    try:
        found = await stripe.call(settings, "GET", "/v1/subscriptions", {"customer": customer, "limit": 10})
        live = [s for s in found.get("data") or [] if s.get("status") in ("active", "trialing", "past_due",
                                                                           "incomplete", "unpaid")]  # fmt: skip
        for sub in live:
            await stripe.call(settings, "DELETE", f"/v1/subscriptions/{sub['id']}",
                              idempotency_key=f"close-{sub['id']}")  # fmt: skip
    except stripe.BillingError as exc:
        raise HTTPException(status_code=exc.status, detail=f"The subscription couldn't be cancelled, so the "
                            f"workspace is still open: {exc.detail}") from exc  # fmt: skip
    return bool(live)


@router.post("/api/workspace-data/close")
async def close_workspace(body: Confirm, request: Request, ws: WorkspaceContext = ADMIN):
    """Close this workspace: no more charges, read-only now, everything deleted after the waiting time."""
    billing = await _billing(request, ws)
    workspace = await request.app.state.workspaces.get(ws.id) or {}
    if workspace.get("closing"):
        raise HTTPException(status_code=409, detail="This workspace is already closing")
    if body.confirm.strip() != (workspace.get("name") or "").strip():
        raise HTTPException(status_code=422, detail="Type the workspace's name exactly to close it")
    holds = await closure.legal_holds(request.app.state.db, ws.id)
    if holds:
        raise HTTPException(status_code=409, detail=f"{len(holds)} case(s) are on legal hold, so this workspace "
                            f"can't be deleted: release the hold first ({', '.join(holds[:3])})")  # fmt: skip
    subscribers = request.app.state.subscribers
    account = await subscribers.get(billing["account_id"]) if billing["account_id"] else None
    cancelled = await _cancel_subscription(request, account)
    if account is not None:
        await subscribers.update(account["id"], status="cancelled", valid_until=datetime.now(UTC))
    user = await request.app.state.users.get(ws.principal.user_id or "") or {}
    closed = await request.app.state.workspaces.mark_closing(ws.id, user.get("email") or ws.principal.name,
                                                             closure.delete_after(request.app.state.settings))  # fmt: skip
    hosted.forget(ws.id)
    await audit(request, ws.principal, "workspace.closing", ws.id,
                details={"delete_after": (closed or {}).get("closing", {}).get("delete_after"),
                         "subscription_cancelled": cancelled})  # fmt: skip
    return {"closing": (closed or {}).get("closing"), "subscription_cancelled": cancelled}


@router.post("/api/workspace-data/reopen")
async def reopen_workspace(request: Request, ws: WorkspaceContext = ADMIN):
    """Keep the workspace after all (before its data is deleted). A plan is needed again to work in it."""
    await _billing(request, ws)
    workspace = await request.app.state.workspaces.get(ws.id) or {}
    if not workspace.get("closing"):
        raise HTTPException(status_code=409, detail="This workspace isn't closing")
    await request.app.state.workspaces.reopen(ws.id)
    hosted.forget(ws.id)
    await audit(request, ws.principal, "workspace.reopened", ws.id)
    return {"closing": None}


@router.post("/api/account/delete")
async def delete_my_account(body: DeleteMe, request: Request, principal: Principal = Depends(get_principal)):
    """Delete your own sign-in, and leave every workspace you're in.

    Refused for the person who pays for a workspace (they close it instead: their sign-in goes with it), and
    for the server's owner and administrators."""
    from argus.storage.user_repo import LOCAL

    if not principal.user_id:
        raise HTTPException(status_code=404, detail="Only people signed in with an account can delete it")
    state = request.app.state
    user = await state.users.get(principal.user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Account not found")
    email = (user.get("email") or "").lower()
    if body.confirm.strip().lower() != email:
        raise HTTPException(status_code=422, detail="Type your email address exactly to delete your account")
    owner = (state.settings.owner_email or "").strip().lower()
    if principal.platform_admin or (owner and email == owner) or user.get("issuer") != LOCAL:
        raise HTTPException(status_code=409, detail="This account is managed by the server's administrator")
    for owned in await state.workspace_billing.owned_by(principal.user_id):
        ws = await state.workspaces.get(owned["workspace_id"])
        if ws is not None:
            raise HTTPException(status_code=409, detail=f"You pay for the workspace “{ws['name']}”: close it under "
                                "Settings → Your data instead (your account is deleted with it)")  # fmt: skip
    for ws in await state.workspaces.list_for_user(principal.user_id):
        await state.workspaces.remove_member(ws["id"], principal.user_id)
        hosted.forget(ws["id"])
    await state.users.delete(principal.user_id)
    await audit(request, principal, "account.deleted", principal.user_id)
    return {"deleted": True}


__all__ = ["router"]
