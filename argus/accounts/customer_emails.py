"""Customers' emails about their account (1.142.0): a welcome, and their free trial ending.

On a server that charges for Argus, with a mail server set up and ``ARGUS_CUSTOMER_EMAILS`` on (the default):

* **Welcome**, once, when someone finishes setting up their account: what to do first (their trial, or the
  workspace they were invited to), and where to get help.
* **Your trial ends in N days**, once per trial, ``TRIAL_WARNING_DAYS`` before it ends, to the person who set up
  the workspace, with a link to choose a plan.
* **Your trial has ended**, once, within a week of it ending without a plan being chosen: the workspace is
  read-only, and the data can still be downloaded.

These are about the service they signed up to (no marketing), so they have no unsubscribe link. Each is sent at
most once: what was sent is remembered in ``app_state``. A background job checks every hour, one replica at a
time. Stripe sends receipts and payment emails.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger("argus.accounts.customer_emails")
LOCK = 0x4152_4755_4355_5354  # "ARGUCUST": one replica at a time
POLL_SECONDS = 3600.0
TRIAL_WARNING_DAYS = 3
ENDED_WITHIN = timedelta(days=7)  # a trial that ended longer ago than this gets no "ended" email


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Any) -> datetime | None:
    if not value:
        return None
    when = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def on(settings: Any) -> bool:
    return bool(settings.hosted_plans and settings.smtp_host and settings.customer_emails)


def _base(settings: Any) -> str:
    return (settings.public_url or "").rstrip("/")


def _sign_off(settings: Any) -> list[str]:
    help_line = f"Questions? Reply to this email, or write to {settings.support_email}." if settings.support_email \
        else f"Questions? Write to us through {_base(settings)}/."  # fmt: skip
    return [help_line, "Argus"]


async def _once(state: Any, key: str) -> bool:
    """True the first time ``key`` is claimed (so each email goes once), False after."""
    store = state.app_state
    if await store.get(key):
        return False
    await store.set(key, {"at": _now().isoformat()})
    return True


async def welcome(app: Any, user: dict[str, Any]) -> bool:
    """The welcome email, once per account, after it is set up."""
    state, settings = app.state, app.state.settings
    if not on(settings) or not user.get("email"):
        return False
    owner = (settings.owner_email or "").strip().lower()
    if owner and user["email"].lower() == owner:
        return False
    if not await _once(state, f"email:welcome:{user['id']}"):
        return False
    name = user.get("preferred_name") or user.get("first_name") or "there"
    customer = bool(await state.workspace_billing.owned_by(user["id"]))
    base = _base(settings)
    if customer:
        days = int(settings.trial_days)
        lines = [f"Hello {name},", "Welcome to Argus. Your workspace is ready.",
                 f"Start with the free trial: everything in the Professional plan for {days} days, no card needed. "
                 f"Choose it under Settings → Plan and billing:\n{base}/?plan=1",
                 "A good first step is a new case: give it a purpose, add what you know, and run a scan. Everything "
                 "you find, and every piece of evidence, stays in the case."]  # fmt: skip
    else:
        lines = [f"Hello {name},", "Welcome to Argus. You've joined your team's workspace: its cases are waiting "
                 f"for you at\n{base}/"]  # fmt: skip
    return bool(await state.mailer.send(user["email"], "Welcome to Argus", lines + _sign_off(settings)))


async def _recipient(state: Any, account: dict[str, Any]) -> tuple[str, str] | None:
    """(email, name) of the person who set up the workspace a billing account pays for."""
    for billing in await state.workspace_billing.by_account(account["id"]):
        if not await state.workspaces.get(billing["workspace_id"]):
            continue
        user = await state.users.get(billing.get("owner_user_id") or "") if billing.get("owner_user_id") else None
        if user and user.get("email"):
            return user["email"], user.get("preferred_name") or user.get("first_name") or "there"
    return None


class CustomerEmails:
    """Trial emails, checked every hour."""

    def __init__(self, app: Any):
        self.app = app

    async def run_once(self, now: datetime | None = None) -> list[tuple[str, str]]:
        """Send what is due; returns (kind, account id) for each email sent."""
        state = self.app.state
        settings = state.settings
        if not on(settings):
            return []
        now = now or _now()
        sent: list[tuple[str, str]] = []
        async with state.db.cluster_lock(LOCK):
            for account in await state.subscribers.list_accounts():
                until = _aware(account.get("valid_until"))
                if account.get("plan") != "trial" or account.get("status") != "trialing" or until is None:
                    continue
                if now < until <= now + timedelta(days=TRIAL_WARNING_DAYS):
                    kind = "trial_ending"
                elif until <= now and now - until <= ENDED_WITHIN:
                    kind = "trial_ended"
                else:
                    continue
                key = f"email:{kind}:{account['id']}:{until.date().isoformat()}"
                if await state.app_state.get(key):
                    continue
                who = await _recipient(state, account)
                if who is None:
                    continue
                if await self._send(kind, who, until, now) and await _once(state, key):
                    sent.append((kind, account["id"]))
        return sent

    async def _send(self, kind: str, who: tuple[str, str], until: datetime, now: datetime) -> bool:
        settings = self.app.state.settings
        email, name = who
        base = _base(settings)
        if kind == "trial_ending":
            days = max(1, round((until - now).total_seconds() / 86400))
            subject = f"Your Argus trial ends in {days} day{'s' if days != 1 else ''}"
            lines = [f"Hello {name},", f"Your free trial of Argus ends on {until:%d %B %Y}.",
                     f"To keep working without a break, choose a plan:\n{base}/?plan=1",
                     "If you don't, your workspace becomes read-only when the trial ends: nothing is deleted, and you "
                     "can choose a plan or download your data at any time."]  # fmt: skip
        else:
            subject = "Your Argus trial has ended"
            lines = [f"Hello {name},", "Your free trial of Argus has ended, and your workspace is now read-only. "
                     "Nothing has been deleted.", f"Choose a plan to carry on where you left off:\n{base}/?plan=1",
                     "Or download everything in it under Settings → Your data."]  # fmt: skip
        return bool(await self.app.state.mailer.send(email, subject, lines + _sign_off(settings)))

    async def run_forever(self, poll_seconds: float = POLL_SECONDS) -> None:
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Customer emails failed")
            await asyncio.sleep(poll_seconds)


__all__ = ["CustomerEmails", "welcome"]
