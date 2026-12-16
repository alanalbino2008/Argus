"""Scans as queued jobs on workers (1.202.0, with ``ARGUS_SCANS_ON_WORKERS``).

The web server records the scan and queues a ``scan.run`` job; a worker runs it. If that worker stops, the scan
is not lost:

- shutting down, it hands the scan over at once: what it found is saved, the scan stays running, and the job goes
  back to the queue;
- crashing, its lease on the job runs out and another worker takes it.

Either way the next worker loads what was found and the entities already finished with, and carries on from
there. The browser's live view follows the scan wherever it runs, as it already did for scans on another replica.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import UTC, datetime
from typing import Any

from argus.core.engine import ArgusEngine
from argus.core.models import InvestigationStatus
from argus.jobs.worker import Context, PermanentError, Released
from argus.storage.recorder import InvestigationRecorder

logger = logging.getLogger("argus.jobs")

SCAN_RUN = "scan.run"
FINISHED = {InvestigationStatus.COMPLETED, InvestigationStatus.CANCELLED, InvestigationStatus.FAILED}


def key(investigation_id: str) -> str:
    return f"scan:{investigation_id}"


def case_import(case_id: str, principal: Any) -> dict[str, Any]:
    """For a scan started from a case: who started it, so the people it is sure of join the case afterwards."""
    return {"case_id": case_id, "key_id": principal.key_id, "name": principal.name, "role": principal.role.value,
            "workspace_id": principal.workspace_id}  # fmt: skip


async def _import_into_case(app: Any, spec: dict[str, Any], inv_id: str, workspace_id: str) -> None:
    from argus.api.people_routes import auto_import
    from argus.security.auth import Principal, Role

    principal = Principal(key_id=spec["key_id"], name=spec["name"], role=Role(spec["role"]),
                          workspace_id=spec.get("workspace_id"))  # fmt: skip
    await auto_import(app, spec["case_id"], inv_id, principal, workspace_id)


async def _end(app: Any, inv: Any, status: InvestigationStatus, reason: str = "") -> None:
    inv.status, inv.completed_at = status, datetime.now(UTC)
    if reason:
        inv.errors.append(reason)
    await app.state.repo.save_investigation(inv)


async def run(ctx: Context) -> dict[str, Any]:
    from argus.api import server

    app, repo = ctx.app, ctx.app.state.repo
    settings = app.state.settings
    inv_id = str(ctx.job.payload.get("investigation_id") or "")
    inv = await repo.get_investigation(inv_id)
    if inv is None:
        raise PermanentError("The scan was deleted before it ran")
    if inv.status in FINISHED:
        return {"status": inv.status.value, "already": True}
    if await repo.heartbeat(inv_id):  # cancelled while it waited (the heartbeat returns the cancel flag)
        await _end(app, inv, InvestigationStatus.CANCELLED)
        return {"status": "cancelled"}
    route = None
    if name := str(ctx.job.payload.get("egress") or ""):
        route = next((r for r in settings.egress_routes if r.name == name), None)
        if route is None:  # never run a scan meant to be hidden without its route
            reason = f"The route {name} is not set up on the worker that took this scan, so it was not run"
            await _end(app, inv, InvestigationStatus.FAILED, reason)
            raise PermanentError(reason)

    engine = ArgusEngine(inv.config, investigation_id=inv_id, egress=route)
    engine.investigation = inv
    if inv.status == InvestigationStatus.RUNNING:  # it ran on a worker that stopped
        saved = await repo.resume_state(inv_id)
        if saved is not None:
            engine.resume(*saved)
    recorder = InvestigationRecorder(repo, engine, flush_interval=settings.persist_flush_interval,
                                     owner=settings.instance_id)  # fmt: skip
    server.INVESTIGATIONS[inv_id] = engine

    async def watch() -> None:
        stop, leave = asyncio.create_task(ctx.stop.wait()), asyncio.create_task(ctx.leaving.wait())
        try:
            await asyncio.wait({stop, leave}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stop.cancel()
            leave.cancel()
        if ctx.stop.is_set():
            engine.cancel()
        else:
            engine.hand_over()

    watcher = asyncio.create_task(watch())
    try:
        await server._run_scan(engine, recorder)
    finally:
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher
    if engine.handed_over:
        raise Released
    for follow_up in (server._after_scan_remediation(app, engine), server._into_knowledge_graph(app, engine),
                      server._evaluate_drift(app, engine) if inv.monitor_id else None,
                      server._evaluate_saved_queries(app, engine),
                      _import_into_case(app, spec, inv_id, inv.workspace_id)
                      if (spec := ctx.job.payload.get("case_import")) else None):  # fmt: skip
        if follow_up is None:
            continue
        try:
            await follow_up
        except Exception:
            logger.exception("A follow-up of scan %s failed", inv_id)
    return {"status": engine.investigation.status.value, "nodes": engine.graph.node_count,
            "resumed_from": engine.resumed_from}  # fmt: skip
