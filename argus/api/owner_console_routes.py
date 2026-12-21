"""The owner console: health, settings, plan allowances, admin keys and the activity log.

Every endpoint needs the owner's full session (password and authenticator code). Every change
also needs a code given within the last 10 minutes, and is recorded in the audit log (secrets
never are: only which setting changed).
"""

from __future__ import annotations

import asyncio
import shutil
import time
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import text

from argus import __version__
from argus.accounts import business, legal
from argus.accounts import stripe_billing as stripe
from argus.accounts.owner import alert as owner_alert
from argus.accounts.owner import box as owner_box
from argus.api.deps import audit
from argus.api.owner_routes import OWNER, console_door, require_owner
from argus.core import runtime_config
from argus.storage import backup as backup_files

router = APIRouter(prefix="/api/owner/console", tags=["owner"], dependencies=[Depends(console_door)])
BACKGROUND = {"owner-config-sync": "Settings sync",
              "notification-dispatcher": "Notifications", "monitor-scheduler": "Scheduled scans"}  # fmt: skip
ELECTED = {"notification-dispatcher", "monitor-scheduler"}  # run by the elected process only (1.203.0)


class ConfigChange(BaseModel):
    values: dict[str, Any] = Field(default_factory=dict)  # a value, or null to go back to the deployment's


class PlansChange(BaseModel):
    plans: dict[str, dict[str, Any]]


class NewIncident(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    impact: Literal["minor", "major", "maintenance"]
    components: list[Literal["app", "scans", "email", "payments"]] = Field(default_factory=list, max_length=4)
    status: Literal["investigating", "identified", "monitoring", "scheduled"] = "investigating"
    message: str = Field(min_length=1, max_length=1000)


class IncidentUpdate(BaseModel):
    status: Literal["investigating", "identified", "monitoring", "resolved", "scheduled"]
    message: str = Field(min_length=1, max_length=1000)


class TestEmail(BaseModel):
    to: str = Field(default="", max_length=320)


# ---------------------------------------------------------------------------- overview and health
def _check(name: str, status: str, detail: str, fix: str = "") -> dict[str, str]:
    return {"name": name, "status": status, "detail": detail, "fix": fix}


async def health(app: Any) -> list[dict[str, str]]:
    """Every check the overview shows (and the owner's alerts watch)."""
    s = app.state.settings
    checks = []
    started = time.monotonic()
    try:
        async with app.state.db.session() as session:
            await session.execute(text("SELECT 1"))
        engine = "PostgreSQL" if "postgres" in (s.database_url or "") else "SQLite"
        checks.append(_check("Database", "ok", f"{engine}, answering in {int((time.monotonic() - started) * 1000)} ms"))
    except Exception as exc:  # noqa: BLE001 - shown, not raised
        checks.append(_check("Database", "error", f"Not answering ({type(exc).__name__})", "Check the database server"))
    public = (s.public_url or "").strip()
    checks.append(_check("Public address", "ok" if public.startswith("https://") else "warn" if public else "error",
                         public or "Not set", "" if public.startswith("https://") else
                         "Set ARGUS_PUBLIC_URL to this server's https:// address: email links and Stripe use it"))  # fmt: skip
    if s.hosted_plans:
        status, detail, fix = legal.health(s)
        checks.append(_check("Legal documents", status, detail, fix))
    checks.append(_check("Encryption", "ok" if owner_box(s).available else "error",
                         "Secrets are stored encrypted" if owner_box(s).available else "No encryption key"))  # fmt: skip
    from argus.security import keyring

    if s.field_encryption or keyring.present():  # 1.243.0
        if keyring.waiting():
            checks.append(_check("Field encryption", "error", f"Waiting for the key service: {keyring.RING.problem}"
                                 .rstrip(": "), "Check the key service and Argus's access to its key"))  # fmt: skip
        else:
            checks.append(_check("Field encryption", "ok" if s.field_encryption else "warn",
                                 f"Case data encrypted, keys wrapped by {s.kms_provider}" if s.field_encryption else
                                 "Turned off: values are being decrypted", ""))  # fmt: skip
    # payments
    if stripe.enabled(s):
        mode = "test mode (no real money)" if s.stripe_secret_key and s.stripe_secret_key.get_secret_value().startswith(
            "sk_test_") else "live"  # fmt: skip
        plans = stripe.plan_prices(s)
        checks.append(_check("Payments", "ok" if plans else "warn", f"Stripe, {mode}; {len(plans)} plan(s) on sale",
                             "" if plans else "Add your plans' price ids under Payments"))  # fmt: skip
        hook = await app.state.subscribers.last_billing_event()
        if not s.stripe_webhook_secret:
            checks.append(_check("Stripe webhook", "error", "No signing secret: payments won't switch plans on",
                                 "Add the webhook signing secret under Payments"))  # fmt: skip
        else:
            checks.append(_check("Stripe webhook", "ok" if hook else "warn",
                                 f"Last event: {hook['type']} at {hook['at'][:16].replace('T', ' ')}" if hook else
                                 "No event received yet", "" if hook else
                                 f"In Stripe, add the endpoint {public or 'https://<this server>'}/api/billing/webhook"))  # fmt: skip
    else:
        checks.append(
            _check("Payments", "off", "Not set up: customers can't pay yet", "Add your Stripe keys under Payments")
        )
    # email
    if s.smtp_host:
        checks.append(_check("Email", "ok", f"Sending through {s.smtp_host}", "Use Send test email to check it"))
    else:
        checks.append(_check("Email", "off", "Not set up: no sign-in links or owner alerts by email",
                             "Add your mail server under Email"))  # fmt: skip
    backups = getattr(app.state, "backups", None)
    if backups is not None:
        level, detail = await backups.health()
        if backups.available or level != "off":
            checks.append(_check("Backups", level, detail, "" if level == "ok" else
                                 "Set ARGUS_BACKUP_DIR and ARGUS_BACKUP_PASSWORD (or back up with argus --backup-to)"))  # fmt: skip
        else:
            checks.append(_check("Backups", "ok", "PostgreSQL: your database provider's backups (check they're on, "
                                                  "with point-in-time recovery)"))  # fmt: skip
        db_file = backup_files.sqlite_path(s.database_url)
        if db_file is not None:
            checks.append(_disk(db_file.parent))
    sources = getattr(app.state, "source_health", None)
    if sources is not None and (check := await sources.check()) is not None:
        checks.append(_check(check["name"], check["status"], check["detail"], check.get("fix", "")))
    jobs = getattr(app.state, "jobs", None)
    if jobs is not None:
        from argus.jobs.queue import health as jobs_health

        line = jobs_health(await jobs.summary())
        checks.append(_check(line["name"], line["status"], line["detail"], line.get("fix", "")))
    from argus.storage import evidence_files

    stored = await evidence_files.health(app.state.db, getattr(app.state, "evidence_objects", None), s.evidence_store)
    if stored is not None:  # 1.206.0
        checks.append(_check(stored["name"], stored["status"], stored["detail"], stored.get("fix", "")))
    from argus.knowledge import backfill

    if (graph := await backfill.health(app.state.db, s.knowledge_graph)) is not None:  # 1.209.0
        checks.append(_check(graph["name"], graph["status"], graph["detail"], graph.get("fix", "")))
    if s.ct_follower and getattr(app.state, "ct_follower", None) is not None:  # 1.214.0
        from argus.collect.ct_follower import health as ct_health

        line = ct_health(await app.state.ct_follower.status())
        checks.append(_check(line["name"], line["status"], line["detail"], line.get("fix", "")))
    if getattr(app.state, "registers", None) is not None and app.state.registers.enabled:  # 1.218.0
        from argus.collect.registers import health as register_health

        line = register_health(await app.state.registers.status())
        checks.append(_check(line["name"], line["status"], line["detail"], line.get("fix", "")))
    from argus.observability import tracing

    if (traced := tracing.health()) is not None:  # 1.205.0
        checks.append(_check(traced["name"], traced["status"], traced["detail"], traced.get("fix", "")))
    signals = app.state.db.signals
    if signals.postgres:  # 1.204.0: servers tell each other about their work at once
        checks.append(_check("Updates between servers", "ok" if signals.connected else "warn",
                             "Pushed at once" if signals.connected else
                             "Not connected: servers find out about each other's work every few seconds instead",
                             "" if signals.connected else "Check the database connection; it reconnects by itself"))  # fmt: skip
    running = {t.get_name() for t in asyncio.all_tasks() if not t.done()}
    from argus.jobs import leader

    elected = await leader.status(app)  # 1.203.0: one process at a time runs the scheduled checks
    for task, label in BACKGROUND.items():
        if task == "monitor-scheduler" and not s.monitors_enabled:
            continue
        if task == "notification-dispatcher" and not s.notifications_enabled:
            continue
        if task in ELECTED and not elected["leader"]:
            ok = elected["live"] and task in elected["loops"]
            checks.append(_check(f"Background: {label}", "ok" if ok else "error",
                                 f"Running on {elected['holder']}" if ok else "No server is running it",
                                 "" if ok else "Start a web server or argus --scheduler: one is elected to run it"))  # fmt: skip
            continue
        checks.append(_check(f"Background: {label}", "ok" if task in running else "error",
                             "Running" if task in running else "Stopped", "" if task in running else "Restart the server"))  # fmt: skip
    return checks


def _disk(folder: Any) -> dict[str, str]:
    try:
        usage = shutil.disk_usage(folder)
    except OSError:
        return _check("Disk space", "warn", "Couldn't measure the free space")
    free_gb, share = usage.free / 1e9, usage.free / usage.total if usage.total else 1
    status = "error" if free_gb < 1 or share < 0.03 else "warn" if free_gb < 5 or share < 0.1 else "ok"
    return _check("Disk space", status, f"{free_gb:.1f} GB free ({share:.0%})",
                  "" if status == "ok" else "Free up space or give the server a bigger disk: Argus stops when it's full")  # fmt: skip


@router.get("/overview")
async def console_overview(request: Request):
    """Health checks, the business at a glance, and recent activity."""
    await require_owner(request)
    s = request.app.state.settings
    summary = None
    if s.hosted_plans:
        accounts = await request.app.state.subscribers.overview()
        ledger = await request.app.state.credits.since(datetime.now(UTC) - timedelta(days=30))
        summary = business.summary(accounts, ledger, plan_prices={}, pack_prices={}, days=30, trial_days=s.trial_days,
                                   payments=await request.app.state.subscribers.payments(limit=10_000))  # fmt: skip
    return {"version": __version__, "health": await health(request.app),
            "business": {"customers": summary["customers"], "attention": len(summary["attention"])} if summary else None,
            "activity": await request.app.state.audit.list(limit=15)}  # fmt: skip


@router.get("/sources/health")
async def source_health(request: Request):
    """What each data source answered at its last daily check."""
    await require_owner(request)
    return await request.app.state.source_health.summary()


@router.get("/sources/usage")
async def paid_source_usage(request: Request):
    """This month's requests to the sources that charge per request, and each one's limit per workspace.

    ``sources`` lists each source (People Data Labs, Brave, Serper, SerpApi, TinEye, Whoxy, SocialFetch) with its
    key set or used this month; ``people_data`` is kept as it was in 1.195.0."""
    from argus.intel import paid_lookups

    await require_owner(request)
    s = request.app.state.settings
    names = {w["id"]: w.get("name") or w["id"] for w in await request.app.state.workspaces.list_all()}
    out: dict[str, Any] = {"sources": []}
    for provider, setting in paid_lookups.LIMITS.items():
        month = await request.app.state.paid_lookups.month(provider)
        for w in month["workspaces"]:
            w["name"] = names.get(w["workspace_id"], w["workspace_id"])
        usage = {**month, "provider": provider, "name": paid_lookups.NAMES[provider], "setting": setting,
                 "limit": int(getattr(s, setting, 0) or 0), "configured": bool(getattr(s, paid_lookups.KEYS[provider]))}  # fmt: skip
        if provider == "people_data":
            out["people_data"] = usage
        if usage["configured"] or usage["total"]:
            out["sources"].append(usage)
    return out


@router.post("/sources/health/check", status_code=202)
async def check_sources_now(request: Request):
    """Check every data source now (a minute or two), rather than waiting for the daily check. 1.201.0: the
    check runs as a queued job; the answer is the job, to follow at ``/jobs/{id}``."""
    from argus.jobs.handlers import SOURCE_HEALTH_CHECK
    from argus.jobs.worker import defaults

    await require_owner(request)
    queue = request.app.state.jobs
    running = await queue.active(SOURCE_HEALTH_CHECK)
    if running:
        return {"job": running}  # already asked for: the same check
    sources = request.app.state.source_health
    last = (await sources.state()).get("last_run")
    if last and datetime.now(UTC) - datetime.fromisoformat(last) < timedelta(minutes=5):
        raise HTTPException(429, "The sources were checked less than 5 minutes ago")
    queued = await queue.enqueue(SOURCE_HEALTH_CHECK, requested_by="owner", **defaults(SOURCE_HEALTH_CHECK))
    await audit(request, OWNER, "owner.source_health_check", "sources", details={"job": queued["id"]})
    return {"job": queued}


@router.get("/evidence-storage")
async def evidence_storage(request: Request):
    """Where evidence files are kept (1.206.0): the configured store, how many files are in the database and in
    object storage, a move under way, and the last sweep. Never the bucket's credentials."""
    await require_owner(request)
    from argus.jobs.handlers import EVIDENCE_MOVE
    from argus.storage import evidence_files

    state = request.app.state
    objects = getattr(state, "evidence_objects", None)
    sweeper = getattr(state, "evidence_sweeper", None)
    return {"store": state.settings.evidence_store, "where": objects.store.describe() if objects else None,
            "counts": await evidence_files.counts(state.db), "moving": await state.jobs.active(EVIDENCE_MOVE),
            "sweep": sweeper.last if sweeper else None}  # fmt: skip


@router.post("/evidence-storage/move", status_code=202)
async def move_evidence(request: Request):
    """Move every evidence file to where ``ARGUS_EVIDENCE_STORE`` says, as a queued job (``/jobs/{id}``)."""
    await require_owner(request)
    from argus.jobs.handlers import EVIDENCE_MOVE
    from argus.jobs.worker import defaults
    from argus.storage import evidence_files

    state = request.app.state
    if getattr(state, "evidence_objects", None) is None:
        raise HTTPException(
            409, "Object storage isn't configured: set ARGUS_EVIDENCE_STORE and the ARGUS_S3_* settings"
        )
    running = await state.jobs.active(EVIDENCE_MOVE)
    if running:
        return {"job": running}
    to = state.settings.evidence_store
    from argus.security import vault

    if to == "s3" and vault.STATE.enabled:
        raise HTTPException(409, "While the case vault is set up, evidence stays in the database")
    left = (await evidence_files.counts(state.db))["database" if to == "s3" else "objects"]["files"]
    if not left:
        raise HTTPException(409, "Every evidence file is already where it belongs")
    queued = await state.jobs.enqueue(EVIDENCE_MOVE, requested_by="owner", **defaults(EVIDENCE_MOVE))
    await audit(request, OWNER, "owner.evidence_move", "evidence", details={"job": queued["id"], "to": to,
                                                                            "files": left})  # fmt: skip
    return {"job": queued}


@router.get("/knowledge-graph")
async def knowledge_graph(request: Request):
    """The knowledge graph (1.208.0): whether it's on, what's in it, how many completed scans are, and the
    backfill running or last run."""
    await require_owner(request)
    from sqlalchemy import select

    from argus.jobs.handlers import KNOWLEDGE_BACKFILL
    from argus.jobs.queue import view
    from argus.knowledge import backfill
    from argus.storage.db import JobRow

    state = request.app.state
    async with state.db.session() as s:
        last = (await s.scalars(select(JobRow).where(JobRow.kind == KNOWLEDGE_BACKFILL, JobRow.finished_at.is_not(None))
                                .order_by(JobRow.finished_at.desc()).limit(1))).first()  # fmt: skip
    return {"enabled": state.settings.knowledge_graph, "graph": await state.knowledge.counts(),
            "scans": await backfill.status(state.db), "running": await state.jobs.active(KNOWLEDGE_BACKFILL),
            "last": view(last) if last else None}  # fmt: skip


@router.get("/upgrade-check")
async def upgrade_check(request: Request):
    """What upgrading to Argus 2.0 changes on this installation and what to do first (1.252.0); changes nothing."""
    await require_owner(request)
    from argus.storage import upgrade_check as check

    state = request.app.state
    return await check.run(state.settings, state.db, state.keys)


@router.get("/ct")
async def ct_follower(request: Request):
    """The Certificate Transparency follower (1.214.0): each log it reads, how far, and whether it is current."""
    await require_owner(request)
    state = request.app.state
    if not state.settings.ct_follower:
        return {"enabled": False, "current": False, "why": "", "list": None, "logs": []}
    return await state.ct_follower.status()


@router.get("/registers")
async def register_copies(request: Request):
    """Local copies of open registers (1.218.0): each one's licence, last import and how many records it holds."""
    await require_owner(request)
    store = request.app.state.registers
    return {"enabled": bool(store.enabled), "registers": await store.status(),
            "folder": bool(request.app.state.settings.register_files)}  # fmt: skip


@router.get("/costs")
async def search_costs(request: Request, days: int = Query(30, ge=1, le=365)):
    """Cost per search across every workspace (1.221.0): requests to outside sources, paid lookups and lookups
    answered locally, this period against the one before."""
    await require_owner(request)
    from argus.storage.cost_repo import report

    return await report(request.app.state.db, days=days)


@router.get("/scoring")
async def scoring_quality_everywhere(request: Request):
    """How well candidate scores match analysts' decisions across every workspace (1.225.0): numbers only."""
    await require_owner(request)
    from argus.intel import scoring_quality as Q
    from argus.intel.subjects import scoring_version

    examples, searches = await Q.collect(request.app.state.db)
    out = Q.report(examples)
    for side in ("v1", "v2"):
        out[side].pop("bands", None)
    return {"scoring": scoring_version(), "searches": searches, **out}


@router.post("/registers/{register}/refresh", status_code=202)
async def refresh_register_copy(request: Request, register: str):
    """Import a register again at the next pass of the scheduler, even if its file hasn't changed."""
    await require_owner(request)
    store = request.app.state.registers
    if register not in store.enabled:
        raise HTTPException(404, "That register isn't turned on here (ARGUS_REGISTERS)")
    await store.request(register)
    await audit(request, OWNER, "owner.register_refresh", "registers", details={"register": register})
    return {"requested": register}


@router.post("/knowledge-graph/backfill", status_code=202)
async def backfill_knowledge(request: Request):
    """Check every completed scan against the knowledge graph and add what's missing, as a queued job."""
    await require_owner(request)
    from argus.jobs.handlers import KNOWLEDGE_BACKFILL
    from argus.jobs.worker import defaults
    from argus.knowledge import backfill

    state = request.app.state
    if not state.settings.knowledge_graph:
        raise HTTPException(409, "The knowledge graph is off: set ARGUS_KNOWLEDGE_GRAPH=true first")
    running = await state.jobs.active(KNOWLEDGE_BACKFILL)
    if running:
        return {"job": running}
    scans = await backfill.status(state.db)
    queued = await state.jobs.enqueue(KNOWLEDGE_BACKFILL, requested_by="owner", **defaults(KNOWLEDGE_BACKFILL))
    await audit(request, OWNER, "owner.knowledge_backfill", "knowledge-graph",
                details={"job": queued["id"], "scans": scans["scans"], "left": scans["left"]})  # fmt: skip
    return {"job": queued}


@router.get("/jobs")
async def console_jobs(request: Request):
    """Background work: jobs waiting, running and finished by kind, the workers taking them, recent failures."""
    await require_owner(request)
    from argus.jobs import leader

    summary = await request.app.state.jobs.summary()
    return {**summary, "role": request.app.state.settings.role, "scheduler": await leader.status(request.app),
            "signals": request.app.state.db.signals.state()}  # fmt: skip


@router.get("/jobs/{job_id}")
async def console_job(job_id: str, request: Request, wait: float = Query(0, ge=0, le=25)):
    """A job. With ``wait``, a job still waiting or running is answered when it finishes, or after ``wait``
    seconds, whichever is first (1.204.0: the console waits for the job's signal instead of asking again and
    again)."""
    await require_owner(request)
    jobs = request.app.state.jobs
    found = await jobs.get(job_id)
    if found is None:
        raise HTTPException(404, "No such job")
    until = time.monotonic() + wait
    while found["status"] in ("queued", "running") and (left := until - time.monotonic()) > 0:
        signals = request.app.state.db.signals
        await signals.wait("job", lambda data: data.get("id") == job_id, min(left, 5.0 if signals.connected else 1.0))
        found = await jobs.get(job_id) or found
    return found


@router.post("/jobs/{job_id}/cancel")
async def console_job_cancel(job_id: str, request: Request):
    """Cancel a waiting job, or ask a running one to stop."""
    await require_owner(request)
    status = await request.app.state.jobs.cancel(job_id)
    if status is None:
        raise HTTPException(404, "No such job")
    await audit(request, OWNER, "owner.job_cancel", job_id, details={"status": status})
    return await request.app.state.jobs.get(job_id)


@router.post("/jobs/{job_id}/retry")
async def console_job_retry(job_id: str, request: Request):
    """Run a failed, dead or cancelled job again."""
    await require_owner(request)
    retried = await request.app.state.jobs.retry(job_id)
    if retried is None:
        raise HTTPException(404, "No such job")
    if not retried:
        status = (await request.app.state.jobs.get(job_id) or {}).get("status")
        raise HTTPException(409, f"Only a failed, dead or cancelled job can be retried (this one is {status})")
    await audit(request, OWNER, "owner.job_retry", job_id)
    return await request.app.state.jobs.get(job_id)


@router.get("/ai-usage")
async def console_ai_usage(request: Request):
    """This month's AI analyst requests: how many, the tokens, what they cost at list prices, and the credits
    customers were charged, with what a credit earns on each plan, to compare."""
    from argus.core.runtime_config import plans_view

    await require_owner(request)
    s = request.app.state.settings
    month = await request.app.state.ai_usage.month()
    values = [{"plan": p["label"], "per_credit_usd": round(p["price_monthly"] / p["monthly_credits"], 4)}
              for p in plans_view() if p["monthly_credits"] and p["price_monthly"]]  # fmt: skip
    charged_cost = sum(t["cost_usd"] for t in month["by_task"].values() if t["credits"])
    return {**month, "model": s.analyst_model or "newest Claude Opus", "reading_model": s.analyst_model_reading or "",
            "effort": s.analyst_effort, "charging": bool(s.hosted_plans),
            "cost_per_credit_usd": round(charged_cost / month["credits"], 4) if month["credits"] else None,
            "credit_values": values}  # fmt: skip


@router.get("/alerts")
async def console_alerts(request: Request):
    """Where alerts go, and the latest ones sent."""
    await require_owner(request)
    alerts = request.app.state.owner_alerts
    s = request.app.state.settings
    return {"enabled": s.owner_alerts_enabled, "to": await alerts.recipient(), "email_ready": bool(s.smtp_host),
            "history": await alerts.history()}  # fmt: skip


@router.post("/alerts/test")
async def console_alerts_test(request: Request):
    """Send today's summary now, as a test that alerts reach you."""
    owner = await require_owner(request)
    alerts = request.app.state.owner_alerts
    to = await alerts.recipient()
    if not request.app.state.settings.smtp_host:
        raise HTTPException(status_code=409, detail="Set up Email first: alerts are sent through your mail server")
    await owner_alert(request.app, to, "Test alert", ["This is a test: alerts reach you.", *await alerts.summary_lines()],
                      security=False, wait=True)  # fmt: skip
    await audit(request, OWNER, "owner.alert_test", owner.get("email"))
    return {"detail": f"Sent to {to}"}


@router.post("/test-email")
async def console_test_email(request: Request, body: TestEmail | None = None):
    """Send a test email (to you, unless another address is given)."""
    session = await require_owner(request)
    s = request.app.state.settings
    owner = await request.app.state.owner.get() or {}
    to = (body.to.strip() if body else "") or owner.get("email", "")
    if not s.smtp_host:
        raise HTTPException(status_code=409, detail="Set up the mail server first")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.account_email_from or s.smtp_from, to, "Argus test email"
    msg["Date"] = formatdate(localtime=False)
    msg.set_content("This is a test from your Argus owner console. If you can read it, email works.")
    result = await request.app.state.mailer.transport.send_email(msg)
    await audit(request, OWNER, "owner.test_email", to, "success" if result.ok else "failure",
                {"session": session["id"]})  # fmt: skip
    if not result.ok:
        raise HTTPException(status_code=502, detail=f"Not sent: {result.error}")
    return {"sent": True, "to": to}


async def _price_exists(settings: Any, price: str) -> bool:
    try:
        await stripe.call(settings, "GET", f"/v1/prices/{price}")
    except stripe.BillingError:
        return False
    return True


@router.post("/test-stripe")
async def console_test_stripe(request: Request):
    """Check the Stripe key works (reads your prices; changes nothing)."""
    await require_owner(request)
    s = request.app.state.settings
    try:
        await stripe.call(s, "GET", "/v1/prices", {"limit": 1})
    except stripe.BillingError as exc:
        raise HTTPException(status_code=502, detail=exc.detail) from exc
    prices = stripe.plan_prices(s)
    found: list[str] = []
    missing: list[str] = []
    for plan, price in prices.items():
        (found if await _price_exists(s, price) else missing).append(plan)
    return {"ok": not missing, "plans_found": found, "plans_missing": missing}


# ---------------------------------------------------------------------------- settings
async def _stored(request: Request) -> dict[str, Any] | None:
    return await request.app.state.app_state.get(runtime_config.STATE_KEY)


@router.get("/config")
async def console_config(request: Request):
    await require_owner(request)
    s = request.app.state.settings
    return {
        "sections": runtime_config.SECTIONS,
        "settings": runtime_config.describe(s, await _stored(request)),
        "encryption": owner_box(s).available,
    }


@router.put("/config")
async def console_config_save(body: ConfigChange, request: Request):
    """Save settings; they apply at once. A value of null goes back to the deployment's."""
    await require_owner(request, fresh=True)
    s = request.app.state.settings
    box = owner_box(s)
    try:
        stored = runtime_config.updated(await _stored(request), body.values, box)
    except runtime_config.ConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.values.get("admin_keys_allowed") is False and await request.app.state.owner.get() is None:
        raise HTTPException(status_code=409, detail="Set up the owner first")
    await request.app.state.app_state.set(runtime_config.STATE_KEY, stored)
    await request.app.state.db.signals.publish("config", {})  # the other servers apply it at once (1.204.0)
    runtime_config.apply(s, stored, box)
    await audit(request, OWNER, "owner.config", "settings",
                details={"changed": sorted(body.values), "reset": sorted(k for k, v in body.values.items() if v is None)})  # fmt: skip
    return {"settings": runtime_config.describe(s, stored)}


# ---------------------------------------------------------------------------- the status page (1.143.0)
@router.get("/incidents")
async def list_incidents(request: Request):
    """The status page as customers see it, and every incident (newest first)."""
    await require_owner(request)
    from argus.accounts import status_page

    items = await status_page.incidents(request.app.state)
    return {"status": await status_page.snapshot(request.app.state), "components": status_page.COMPONENTS,
            "incidents": sorted(items, key=lambda i: i["created_at"], reverse=True)}  # fmt: skip


@router.post("/incidents", status_code=201)
async def new_incident(body: NewIncident, request: Request):
    await require_owner(request)  # no fresh code: during an outage, telling customers comes first
    from argus.accounts import status_page

    incident = await status_page.open_incident(request.app.state, title=body.title.strip(), impact=body.impact,
                                               components=list(body.components), message=body.message.strip(),
                                               status=body.status)  # fmt: skip
    await audit(request, OWNER, "owner.incident", incident["id"], details={"title": incident["title"],
                                                                         "impact": body.impact})  # fmt: skip
    return incident


@router.post("/incidents/{incident_id}")
async def incident_update(incident_id: str, body: IncidentUpdate, request: Request):
    await require_owner(request)
    from argus.accounts import status_page

    incident = await status_page.update_incident(request.app.state, incident_id, status=body.status,
                                                 message=body.message.strip())  # fmt: skip
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    await audit(request, OWNER, "owner.incident_update", incident_id, details={"status": body.status})
    return incident


@router.delete("/incidents/{incident_id}", status_code=204)
async def incident_delete(incident_id: str, request: Request):
    await require_owner(request, fresh=True)
    from argus.accounts import status_page

    if not await status_page.delete_incident(request.app.state, incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    await audit(request, OWNER, "owner.incident_delete", incident_id)


@router.get("/plans")
async def console_plans(request: Request):
    await require_owner(request)
    return {"plans": runtime_config.plans_view()}


@router.put("/plans")
async def console_plans_save(body: PlansChange, request: Request):
    """Change each plan's price and monthly credits (applies at once)."""
    await require_owner(request, fresh=True)
    s = request.app.state.settings
    try:
        stored = runtime_config.updated_plans(await _stored(request), body.plans)
    except runtime_config.ConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await request.app.state.app_state.set(runtime_config.STATE_KEY, stored)
    await request.app.state.db.signals.publish("config", {})  # the other servers apply it at once (1.204.0)
    runtime_config.apply(s, stored, owner_box(s))
    await audit(request, OWNER, "owner.plans", "plans", details={"plans": body.plans})
    return {"plans": runtime_config.plans_view()}


# ---------------------------------------------------------------------------- field encryption (1.243.0)
class DestroyKey(BaseModel):
    confirm: str = Field(max_length=16)  # the key's id, typed again


@router.get("/encryption")
async def encryption_status(request: Request):
    """Field encryption: the key service, every field key (id, state, how many values it seals), case keys,
    and the re-encryption pass. Never a key."""
    await require_owner(request)
    return await request.app.state.field_keys.status()


@router.post("/encryption/rotate", status_code=202)
async def encryption_rotate(request: Request):
    """A new field key: active once every server has loaded it; values then move onto it in the background."""
    await require_owner(request, fresh=True)
    from argus.security.kms import KeyServiceError

    try:
        made = await request.app.state.field_keys.rotate()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except KeyServiceError as exc:
        raise HTTPException(502, str(exc)) from exc
    await audit(request, OWNER, "owner.keys_rotate", made["id"], details={"active_from": made["active_from"]})
    return made


@router.post("/encryption/rewrap")
async def encryption_rewrap(request: Request):
    """Every field key wrapped again with the configured key service's key (after changing ARGUS_KMS_KEY, or to
    move to the key's newest version). No value is rewritten."""
    await require_owner(request, fresh=True)
    from argus.security.kms import KeyServiceError

    try:
        done = await request.app.state.field_keys.rewrap()
    except KeyServiceError as exc:
        raise HTTPException(502, str(exc)) from exc
    await audit(request, OWNER, "owner.keys_rewrap", "field-keys", details=done)
    return done


@router.delete("/encryption/keys/{kid}", status_code=204)
async def encryption_destroy(kid: str, body: DestroyKey, request: Request):
    """Destroy a retired field key. Backups taken while it was in use can no longer be read. Refused while any
    value or case key still needs it."""
    await require_owner(request, fresh=True)
    if body.confirm != kid:
        raise HTTPException(422, "Type the key's id to confirm")
    try:
        await request.app.state.field_keys.destroy(kid)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    await audit(request, OWNER, "owner.keys_destroy", kid)


# ---------------------------------------------------------------------------- admin keys and the log
@router.get("/keys")
async def console_keys(request: Request):
    """Every API key on the server (only their names and first characters)."""
    await require_owner(request)
    return {
        "keys": await request.app.state.keys.list(),
        "admin_keys_allowed": request.app.state.settings.admin_keys_allowed,
    }


@router.post("/keys/{key_id}/revoke")
async def console_revoke_key(key_id: str, request: Request):
    await require_owner(request, fresh=True)
    if not await request.app.state.keys.revoke(key_id):
        raise HTTPException(status_code=404, detail="No such key, or already revoked")
    await audit(request, OWNER, "key.revoke", key_id)
    return {"revoked": True}


@router.get("/activity")
async def console_activity(request: Request, limit: int = Query(100, ge=1, le=500),
                           action: str = Query("", max_length=64)):  # fmt: skip
    await require_owner(request)
    return {"events": await request.app.state.audit.list(limit=limit, action=action or None)}
